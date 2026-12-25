// Command artex runs the ARTEX backend and exposes a Hermess-style CLI.
//
// Usage:
//
//	artex                     # banner + help, then starts the backend server
//	artex server [flags]      # run the backend HTTP/API server (default behavior)
//	artex model [list]        # list LLM profiles from the database
//	artex config [get|set]    # read/write config.json values
//	artex setup               # interactive setup wizard
//	artex doctor              # diagnose configuration and connectivity
//	artex tools               # list available agent tools
//	artex --version | -v      # print version and exit
//	artex --help | -h         # print help and exit
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/internal/captcha"
	"github.com/Autumn-27/artex/internal/clihelp"
	"github.com/Autumn-27/artex/internal/totp"
	"github.com/Autumn-27/artex/internal/vedascatalog"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server"
	"github.com/Autumn-27/artex/telemetry"
)

// configSnapshot is the single startup log line describing the effective
// configuration. It carries no credential material: the DSN is passed through
// config.Redact, and no key or token value is ever included.
type configSnapshot struct {
	Version           string   `json:"version"`
	ConfigFile        string   `json:"config_file"`
	ConfigFileFound   bool     `json:"config_file_found"`
	PGDSN             string   `json:"pg_dsn"`
	PGDSNSource       string   `json:"pg_dsn_source"`
	DataDir           string   `json:"data_dir"`
	SkillDir          string   `json:"skill_dir"`
	KeyDir            string   `json:"key_dir"`
	Addr              string   `json:"addr"`
	Proxy             string   `json:"proxy"`
	NoiseProfile      string   `json:"noise_profile"`
	UntrustedBoundary bool     `json:"untrusted_boundary"`
	TrustedProxies    []string `json:"trusted_proxies"`
}

// logConfigSnapshot emits one structured line so an operator can reproduce the
// exact configuration of a run from the logs. A serialization failure is
// reported but never aborts startup.
func logConfigSnapshot(s configSnapshot) {
	b, err := json.Marshal(s)
	if err != nil {
		slog.Warn("[config] snapshot unavailable", "err", err)
		return
	}
	slog.Info("[config] snapshot " + string(b))
}

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

// revision is the full source commit, injected via
// -ldflags "-X main.revision=<sha>". Empty when the build had no git context.
var revision = ""

const banner = `
    _    ____ _____ _______  __
   / \  |  _ \_   _| ____\ \/ /
  / _ \ | |_) || | |  _|  \  /
 / ___ \|  _ < | | | |___ /  \
/_/   \_\_| \_\|_| |_____/_/\_\
`

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println(clihelp.T("  AI autonomous penetration testing system", "  Sistem pengujian penetrasi otonom berbasis AI"))
	fmt.Printf(clihelp.T("  version %s  ·  %s/%s  ·  %s  ·  listening on %s\n\n", "  versi %s  ·  %s/%s  ·  %s  ·  mendengarkan pada %s\n\n"),
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// printHelp writes the Hermess-style help text to stdout.
func printHelp() {
	fmt.Print(banner)
	fmt.Println(clihelp.T("  AI autonomous penetration testing system", "  Sistem pengujian penetrasi otonom berbasis AI"))
	fmt.Println()
	fmt.Println(clihelp.T("Usage:", "Penggunaan:"))
	fmt.Println("  artex                     " + clihelp.T("banner + help, then start the backend server", "banner + yordam, keyin backend serverni ishga tushirish"))
	fmt.Println("  artex server [flags]      " + clihelp.T("run the backend HTTP/API server", "backend HTTP/API serverni ishga tushirish"))
	fmt.Println("  artex model [list]        " + clihelp.T("list LLM profiles from the database", "LLM profil ro'yxatini ma'lumotlar bazasidan ko'rsatish"))
	fmt.Println("  artex config [get|set]    " + clihelp.T("read/write config.json values", "config.json qiymatlarini o'qish/ozgartirish"))
	fmt.Println("  artex setup               " + clihelp.T("interactive setup wizard", "interaktiv sozlash barchasi"))
	fmt.Println("  artex doctor              " + clihelp.T("diagnose configuration and connectivity", "sozlanish va ulanishni tekshirish"))
	fmt.Println("  artex tools               " + clihelp.T("list available agent tools", "mavjud agen vositalar ro'yxatini ko'rsatish"))
	fmt.Println("  artex totp <add|list|remove|code> " + clihelp.T("manage TOTP secrets for automatic 2FA", "avtomatik 2FA uchun TOTP maxflorlarini boshqarish"))
	fmt.Println("  artex --version | -v      " + clihelp.T("print version and exit", "versiyani chiqib ketish"))
	fmt.Println("  artex --help | -h         " + clihelp.T("print help and exit", "yordamni chiqib ketish"))
	fmt.Println()
	fmt.Println(clihelp.T("Examples:", "Misollar:"))
	fmt.Println("  artex server -addr=0.0.0.0:8787")
	fmt.Println("  artex model list")
	fmt.Println("  artex config get database.dsn")
	fmt.Println("  artex setup")
	fmt.Println("  artex doctor")
	fmt.Println()
}

// flagWasSet reports whether the operator passed the named flag.
func flagWasSet(fs *flag.FlagSet, name string) bool {
	set := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})
	return set
}

// envBool reads a boolean environment variable, or def when it is unset or not a
// boolean.
func envBool(name string, def bool) bool {
	v, err := strconv.ParseBool(strings.TrimSpace(os.Getenv(name)))
	if err != nil {
		return def
	}
	return v
}

// envDuration reads a Go duration environment variable (or integer seconds),
// returning def when unset or invalid.
func envDuration(name string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return def
	}
	if d, err := time.ParseDuration(raw); err == nil && d > 0 {
		return d
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	return def
}

// runServer contains the original main() body: parse server flags, open stores,
// start the HTTP server, wait for shutdown. Returns an exit code.
func runServer(args []string) int {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Println(clihelp.T("Usage: artex server [flags]", "Penggunaan: artex server [bayroqlar]"))
		fs.PrintDefaults()
	}

	var (
		addr                     = fs.String("addr", "127.0.0.1:8787", clihelp.T("HTTP listen address", "alamat HTTP untuk mendengarkan"))
		dataDir                  = fs.String("data", filepath.Join(config.BaseDir(), "data"), clihelp.T("runtime data directory: traffic index, task files, transcripts (default: data/ next to the executable)", "direktori data runtime: indeks trafik, berkas tugas, transkrip (default: data/ di samping executable)"))
		proxy                    = fs.String("proxy", "127.0.0.1:8788", clihelp.T("traffic recording proxy address (empty to disable)", "alamat proxy perekam trafik (kosongkan untuk menonaktifkan)"))
		execUID                  = fs.Int("exec-uid", server.DefaultExecUID, clihelp.T("uid that agent processes run as (Bash, shell, custom tools, MCP stdio); -1 turns the drop off", "uid yang dipakai proses agen saat berjalan (Bash, shell, alat kustom, MCP stdio); -1 untuk menonaktifkan drop"))
		execGID                  = fs.Int("exec-gid", server.DefaultExecGID, clihelp.T("gid that agent processes run as", "gid yang dipakai proses agen saat berjalan"))
		sharedBrowser            = fs.Bool("shared-browser", envBool("ARTEX_SHARED_BROWSER", false), clihelp.T("opt-in: run a shared browser with live view and operator take-over in the web UI; default false gives each agent run a private headless browser (env ARTEX_SHARED_BROWSER)", "opt-in: menjalankan browser bersama dengan tampilan langsung dan pengambilalihan oleh operator di UI web; default false membuat setiap proses agen menggunakan browser headless privat (env ARTEX_SHARED_BROWSER)"))
		sharedBrowserHeaded      = fs.Bool("shared-browser-headed", envBool("ARTEX_BROWSER_HEADED", false), clihelp.T("opt-in: launch the shared browser headed instead of headless so an operator can complete an interactive login; requires DISPLAY on the server host (env ARTEX_BROWSER_HEADED)", "opt-in: menjalankan browser bersama dalam mode headed, bukan headless, agar operator dapat menyelesaikan login interaktif; memerlukan DISPLAY di host server (env ARTEX_BROWSER_HEADED)"))
		sharedBrowserLockTimeout = fs.Duration("shared-browser-lock-timeout", envDuration("ARTEX_SHARED_BROWSER_LOCK_TIMEOUT", server.DefaultSharedBrowserLockTimeout), clihelp.T("how long an idle operator take-over or ask_operator hold keeps the shared browser before automatically expiring (env ARTEX_SHARED_BROWSER_LOCK_TIMEOUT)", "berapa lama pengambilalihan operator saat idle atau penahanan ask_operator menahan browser bersama sebelum berakhir otomatis (env ARTEX_SHARED_BROWSER_LOCK_TIMEOUT)"))
		devNoIsolation           = fs.Bool(server.DevNoIsolationFlag, false, clihelp.T("DEVELOPMENT ONLY: start even when the agent isolation self-test fails (legacy alias for ARTEX_ALLOW_UNISOLATED=1); agent processes and file tools may then read the server's keys, config and database credentials", "KHUSUS PENGEMBANGAN: tetap mulai meskipun uji mandiri isolasi agen gagal (alias lama untuk ARTEX_ALLOW_UNISOLATED=1); proses agen dan alat berkas kemudian dapat membaca kunci server, konfigurasi, dan kredensial basis data"))
		rotateSecrets            = fs.Bool("rotate-secrets", false, clihelp.T("re-encrypt database secrets from -rotate-old-secret-file to -rotate-new-secret-file, invalidate active JWT sessions, and exit", "enkripsi ulang rahasia basis data dari -rotate-old-secret-file ke -rotate-new-secret-file, batalkan sesi JWT aktif, lalu keluar"))
		rotateOldSecretFile      = fs.String("rotate-old-secret-file", "", clihelp.T("path to current secret.key (used with -rotate-secrets)", "jalur ke secret.key saat ini (digunakan bersama -rotate-secrets)"))
		rotateNewSecretFile      = fs.String("rotate-new-secret-file", "", clihelp.T("path to staged new secret.key (used with -rotate-secrets)", "jalur ke secret.key baru yang disiapkan (digunakan bersama -rotate-secrets)"))
		exportEgressGuardScope   = fs.Bool("export-egress-guard-scope", false, clihelp.T("print the operator-approved task scope in the form egress-guard/export-scope.sh reads, and exit", "cetak cakupan tugas yang disetujui operator dalam format yang dibaca egress-guard/export-scope.sh, lalu keluar"))
		exportEgressGuardTasks   = fs.String("export-egress-guard-tasks", "", clihelp.T("comma-separated task ids for -export-egress-guard-scope (default: every task that is not finished)", "ID tugas yang dipisahkan koma untuk -export-egress-guard-scope (default: semua tugas yang belum selesai)"))
	)
	vedasRoot := fs.String("vedas-catalog-root", "", clihelp.T("inspect an operator-staged VEDAS catalog under this absolute directory and exit", "periksa katalog VEDAS yang ditempatkan operator di direktori absolut ini, lalu keluar"))
	vedasRevision := fs.String("vedas-revision", "", clihelp.T("full commit SHA of the staged VEDAS snapshot", "SHA commit lengkap dari snapshot VEDAS yang disiapkan"))
	vedasQuery := fs.String("vedas-query", "", clihelp.T("optional VEDAS path or template ID substring", "substring opsional dari path VEDAS atau ID templat"))
	vedasOffset := fs.Int("vedas-offset", 0, clihelp.T("VEDAS catalog page offset", "offset halaman katalog VEDAS"))
	vedasLimit := fs.Int("vedas-limit", 50, clihelp.T("VEDAS catalog page size (maximum 100)", "ukuran halaman katalog VEDAS (maksimum 100)"))

	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		fs.Usage()
		return 2
	}

	vedasMode := flagWasSet(fs, "vedas-catalog-root") || flagWasSet(fs, "vedas-revision") ||
		flagWasSet(fs, "vedas-query") || flagWasSet(fs, "vedas-offset") || flagWasSet(fs, "vedas-limit")
	modeCount := 0
	if vedasMode {
		modeCount++
	}
	if *rotateSecrets {
		modeCount++
	}
	if *exportEgressGuardScope {
		modeCount++
	}
	if modeCount > 1 {
		slog.Error("[cli] mutually exclusive modes requested",
			"vedas", vedasMode,
			"rotate_secrets", *rotateSecrets,
			"export_egress_guard_scope", *exportEgressGuardScope,
		)
		return 1
	}

	if vedasMode {
		if !flagWasSet(fs, "vedas-catalog-root") {
			slog.Error("[vedas] catalog unavailable", "err", "-vedas-catalog-root is required")
			return 1
		}
		page, err := vedascatalog.Read(*vedasRoot, *vedasRevision, *vedasQuery, *vedasOffset, *vedasLimit)
		if err == nil {
			err = json.NewEncoder(os.Stdout).Encode(page)
		}
		if err != nil {
			slog.Error("[vedas] catalog unavailable", "err", err)
			return 1
		}
		return 0
	}

	if *rotateSecrets {
		return runRotateSecrets(*rotateOldSecretFile, *rotateNewSecretFile)
	}
	if *exportEgressGuardScope {
		return runExportEgressGuardScope(*exportEgressGuardTasks, os.Stdout)
	}

	server.BuildVersion = version
	server.BuildCommit = revision

	printBanner(*addr)

	server.StartLogCapture()

	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	_, statErr := os.Stat(cfgPath)
	cfgFound := statErr == nil

	skillDir, err := config.SkillDir()
	if err != nil {
		slog.Error("[config] skill directory unavailable", "err", err)
		return 1
	}
	if abs, e := filepath.Abs(skillDir); e == nil {
		skillDir = abs
	}
	keyDir := config.KeyDir()
	trusted, err := server.ParseTrustedProxies(os.Getenv("ARTEX_TRUSTED_PROXIES"))
	if err != nil {
		slog.Error("[config] invalid ARTEX_TRUSTED_PROXIES", "err", err)
		return 1
	}
	trustedAddrs := make([]string, 0, len(trusted))
	for _, p := range trusted {
		trustedAddrs = append(trustedAddrs, p.String())
	}

	dsn, dsnSource, dsnErr := config.PostgresDSN()
	if dsnErr != nil {
		dsn, dsnSource = "", "unavailable"
	}
	logConfigSnapshot(configSnapshot{
		Version:           version,
		ConfigFile:        cfgPath,
		ConfigFileFound:   cfgFound,
		PGDSN:             config.Redact(dsn),
		PGDSNSource:       dsnSource,
		DataDir:           *dataDir,
		SkillDir:          skillDir,
		KeyDir:            keyDir,
		Addr:              *addr,
		Proxy:             *proxy,
		NoiseProfile:      egress.ProfileFromEnv().Name,
		UntrustedBoundary: agent.UntrustedBoundaryEnabled(),
		TrustedProxies:    trustedAddrs,
	})

	priv, err := server.ResolveExecPrivilege(*execUID, *execGID, flagWasSet(fs, "exec-uid") || flagWasSet(fs, "exec-gid"))
	if err != nil {
		slog.Error("[config] resolve exec privilege failed", "err", err)
		return 1
	}
	if err := server.PrepareExecPrivilege(&priv, *dataDir, config.KeyDir(), config.Path()); err != nil {
		slog.Error("[config] prepare exec privilege failed", "err", err)
		return 1
	}
	if err := server.InstallBashShim(priv); err != nil {
		slog.Error("[config] install bash shim failed", "err", err)
		return 1
	}
	keyLockErr := errors.Join(server.LockDownKeyDir(keyDir), server.LockDownCAKey(*dataDir), server.LockDownPrivateDataDirs(*dataDir))
	selfTest := server.IsolationSelfTest(priv, server.IsolationTargets{
		DataDir: *dataDir, KeyDir: keyDir, ConfigPath: cfgPath, SkillDir: skillDir, DSN: dsn,
	})
	if keyLockErr != nil {
		selfTest = errors.Join(keyLockErr, selfTest)
	}
	allowUnisolated := server.AllowUnisolatedFromEnv() || *devNoIsolation
	isolation, err := server.EnforceIsolation(runtime.GOOS, priv, selfTest, allowUnisolated)
	if err != nil {
		slog.Error("[config] enforce isolation failed", "err", err)
		return 1
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	shutdownTelemetry, err := telemetry.Init(ctx, version)
	if err != nil {
		slog.Error("[telemetry] init failed, continuing without trace export", "err", err)
	} else if telemetry.Enabled() {
		slog.Info("[telemetry] OpenTelemetry trace export enabled")
	}

	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	postureCheck := server.SecurityPostureCheck{EgressMode: os.Getenv("EGRESS_MODE")}
	postureCtx, cancelPostureRead := context.WithTimeout(ctx, 5*time.Second)
	posture, postureErr := mgr.PG().GetTargetGatePosture(postureCtx)
	cancelPostureRead()
	if postureErr != nil {
		postureCheck.TargetGatePostureUnavailable = true
	} else {
		postureCheck.UngatedActiveTasks = posture.UngatedUnfinishedTasks
		postureCheck.TargetGateOptedOut = posture.ExplicitOptOutTasks > 0
	}
	server.LogSecurityStartupWarnings(postureCheck)

	sandboxCfg, err := sandbox.PanelConfigFromEnv()
	if err != nil {
		slog.Error("[sandbox] invalid configuration", "err", err)
		return 1
	}
	var sandboxClient server.SandboxClient
	if sandboxCfg.Mode == sandbox.ModeRequired {
		sandboxClient = sandbox.NewClient(sandboxCfg.RunnerURL, sandboxCfg.RunnerToken)
		hctx, hcancel := context.WithTimeout(ctx, 5*time.Second)
		h, herr := sandboxClient.Health(hctx)
		hcancel()
		if herr != nil || !h.OK || !h.Docker {
			slog.Warn("[sandbox] ARTEX_SANDBOX=required: runner is currently unavailable; tasks will be refused until artex-runner is healthy", "runner_url", sandboxCfg.RunnerURL, "err", herr)
		} else {
			slog.Info("[sandbox] ARTEX_SANDBOX=required: connected to artex-runner", "runner_url", sandboxCfg.RunnerURL, "workers", h.Workers, "version", h.Version)
		}
	} else {
		server.LogSandboxOffBanner()
	}

	srv := server.New(ctx, mgr, skillDir, *dataDir, keyDir, server.WithSecretScrub(), server.WithTrustedProxies(trusted), server.WithExecPrivilege(priv), server.WithIsolationStatus(isolation), server.WithSharedBrowser(*sharedBrowser), server.WithSharedBrowserHeaded(*sharedBrowserHeaded), server.WithSharedBrowserLockTimeout(*sharedBrowserLockTimeout), server.WithSandbox(sandboxClient, sandboxCfg.Mode))
	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}

	go func() {
		slog.Info("ARTEX backend listening", "version", version, "addr", *addr, "data", *dataDir, "workers", mgr.Workers())
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}()

	<-ctx.Done()

	slog.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	httpErr := httpSrv.Shutdown(shutdownCtx)
	cancel()
	if httpErr != nil {
		slog.Error("http shutdown failed", "err", httpErr)
	}
	drainCtx, drainCancel := context.WithTimeout(context.Background(), 15*time.Second)
	drainErr := srv.Wait(drainCtx)
	drainCancel()
	if drainErr != nil {
		slog.Error("task drain failed", "err", drainErr)
	}
	srv.FlushLLMHealth()
	telemetryCtx, telemetryCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := shutdownTelemetry(telemetryCtx); err != nil {
		slog.Error("[telemetry] flush failed", "err", err)
	}
	telemetryCancel()
	if httpErr != nil || drainErr != nil {
		return 1
	}
	return 0
}

// shutdownContext deliberately does not derive from signalCtx.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}

// runModel lists LLM profiles from the database.
func runModel(args []string) int {
	fs := flag.NewFlagSet("model", flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Println(clihelp.T("Usage: artex model [list]", "Penggunaan: artex model [ro'yxat]"))
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		fs.Usage()
		return 2
	}

	dsn, _, err := config.PostgresDSN()
	if err != nil {
		slog.Error("[model] database DSN unavailable", "err", err)
		return 1
	}
	pg, err := db.Open(dsn)
	if err != nil {
		slog.Error("[model] open database failed", "err", err)
		return 1
	}
	defer pg.Close()

	profiles, err := pg.ListProfiles()
	if err != nil {
		slog.Error("[model] list profiles failed", "err", err)
		return 1
	}

	if len(profiles) == 0 {
		fmt.Println(clihelp.T("No LLM profiles found.", "LLM profillari topilmadi."))
		return 0
	}

	fmt.Printf(clihelp.T("LLM profiles (%d):\n", "LLM profillari (%d):\n"), len(profiles))
	fmt.Println()
	for _, p := range profiles {
		def := ""
		if p.IsDefault {
			def = clihelp.T(" (default)", " (standart)")
		}
		fmt.Printf("  %s  %-20s  %-15s  %-30s%s\n",
			i64s(p.ID), p.Format, p.Model, p.Name, def)
	}
	fmt.Println()
	fmt.Println(clihelp.T("Use 'artex server' to start the backend with these profiles.", "Ushbu profillarga ega backendni ishga tushirish uchun 'artex server' ni ishga tushiring."))
	return 0
}

// runConfig reads or writes config.json values.
func runConfig(args []string) int {
	if len(args) == 0 {
		// Print the whole config
		cfg, err := config.Load()
		if err != nil {
			slog.Error("[config] load failed", "err", err)
			return 1
		}
		b, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			slog.Error("[config] marshal failed", "err", err)
			return 1
		}
		fmt.Println(string(b))
		return 0
	}

	cmd := args[0]
	switch cmd {
	case "get":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, clihelp.T("Usage: artex config get <key>", "Penggunaan: artex config get <kalit>"))
			return 2
		}
		return configGet(args[1])
	case "set":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, clihelp.T("Usage: artex config set <key> <value>", "Penggunaan: artex config set <kalit> <qiymat>"))
			return 2
		}
		return configSet(args[1], args[2])
	default:
		fmt.Fprintf(os.Stderr, clihelp.T("unknown config subcommand: %s\n", "nomalum config alt-buyrug'i: %s\n"), cmd)
		return 2
	}
}

func configGet(key string) int {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("[config] load failed", "err", err)
		return 1
	}
	// Navigate the config struct by dotted key (e.g. "database.dsn")
	v, ok := navigateConfig(cfg, key)
	if !ok {
		fmt.Fprintf(os.Stderr, clihelp.T("config key not found: %s\n", "config kaliti topilmadi: %s\n"), key)
		return 1
	}
	fmt.Println(v)
	return 0
}

func configSet(key, value string) int {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("[config] load failed", "err", err)
		return 1
	}
	if !setNavigateConfig(&cfg, key, value) {
		fmt.Fprintf(os.Stderr, clihelp.T("config key not found or not settable: %s\n", "config kaliti topilmadi yoki o'rnatilmaydi: %s\n"), key)
		return 1
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		slog.Error("[config] marshal failed", "err", err)
		return 1
	}
	path := config.Path()
	if err := os.WriteFile(path, b, 0o644); err != nil {
		slog.Error("[config] write failed", "path", path, "err", err)
		return 1
	}
	slog.Info("[config] written", "path", path)
	return 0
}

// navigateConfig reads a dotted key from a Config struct.
func navigateConfig(cfg config.Config, key string) (string, bool) {
	parts := strings.Split(key, ".")
	if len(parts) == 0 {
		return "", false
	}
	switch parts[0] {
	case "database":
		if len(parts) == 1 {
			b, _ := json.Marshal(cfg.Database)
			return string(b), true
		}
		switch parts[1] {
		case "dsn":
			return cfg.Database.DSN, true
		case "host":
			return cfg.Database.Host, true
		case "port":
			return strconv.Itoa(cfg.Database.Port), true
		case "user":
			return cfg.Database.User, true
		case "password":
			if cfg.Database.Password != "" {
				return "****", true
			}
			return "", true
		case "dbname":
			return cfg.Database.DBName, true
		case "sslmode":
			return cfg.Database.SSLMode, true
		}
	case "skill_dir":
		return cfg.SkillDir, true
	}
	return "", false
}

// setNavigateConfig sets a dotted key on a Config struct.
func setNavigateConfig(cfg *config.Config, key, value string) bool {
	parts := strings.Split(key, ".")
	if len(parts) == 0 {
		return false
	}
	switch parts[0] {
	case "database":
		if len(parts) == 2 {
			switch parts[1] {
			case "dsn":
				cfg.Database.DSN = value
				return true
			case "host":
				cfg.Database.Host = value
				return true
			case "port":
				n, err := strconv.Atoi(value)
				if err != nil {
					return false
				}
				cfg.Database.Port = n
				return true
			case "user":
				cfg.Database.User = value
				return true
			case "password":
				cfg.Database.Password = value
				return true
			case "dbname":
				cfg.Database.DBName = value
				return true
			case "sslmode":
				cfg.Database.SSLMode = value
				return true
			}
		}
	case "skill_dir":
		cfg.SkillDir = value
		return true
	}
	return false
}

// runSetup runs an interactive setup wizard.
func runSetup(args []string) int {
	fmt.Println(clihelp.T("=== ARTEX Setup Wizard ===", "=== ARTEX Sozlash Barchasi ==="))
	fmt.Println()

	// Check for existing config
	cfg, err := config.Load()
	if err != nil {
		slog.Warn("[setup] could not read existing config, starting fresh", "err", err)
	}
	// config.Load returns a zero Config when the file is missing; check the file
	// directly to decide whether we're overwriting.
	_, cfgStatErr := os.Stat(config.Path())
	existing := cfgStatErr == nil

	if existing {
		fmt.Println(clihelp.T("An existing config.json was found.", "Mavjud config.json topildi."))
		fmt.Println()
	}

	// Database DSN
	fmt.Print(clihelp.T("PostgreSQL DSN (or leave blank for ARTEX_PG_DSN env): ", "PostgreSQL DSN (yoki bo'sh qoldiring, ARTEX_PG_DSN environ uchun): "))
	dsn := readLine()
	if dsn == "" {
		dsn = os.Getenv("ARTEX_PG_DSN")
	}
	if dsn != "" {
		cfg.Database.DSN = dsn
	}

	// Skill dir
	fmt.Print(clihelp.T("Skill directory [./skills]: ", "Qobiliyat katalogi [./skills]: "))
	skillDir := readLine()
	if skillDir == "" {
		skillDir = "./skills"
	}
	cfg.SkillDir = skillDir

	// Write config
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		slog.Error("[setup] marshal failed", "err", err)
		return 1
	}
	path := config.Path()
	if err := os.WriteFile(path, b, 0o644); err != nil {
		slog.Error("[setup] write failed", "path", path, "err", err)
		return 1
	}
	fmt.Println()
	fmt.Printf(clihelp.T("Config written to %s\n", "Config %s ga yozildi\n"), path)
	fmt.Println(clihelp.T("Next: run 'artex server' to start the backend.", "Keyingi qadam: backendni ishga tushirish uchun 'artex server' ni ishga tushiring."))
	return 0
}

// runDoctor diagnoses the ARTEX installation.
func runDoctor(args []string) int {
	fmt.Println(clihelp.T("=== ARTEX Doctor ===", "=== ARTEX Doktor ==="))
	fmt.Println()

	issues := 0

	// Version
	fmt.Printf("  %s %s (%s/%s, %s)\n",
		clihelp.T("version:", "versiya:"), version, runtime.GOOS, runtime.GOARCH, runtime.Version())

	// Config file
	cfgPath := config.Path()
	_, statErr := os.Stat(cfgPath)
	if statErr != nil {
		fmt.Printf("  %s: %s (%v)\n",
			clihelp.T("config file", "config fayli"), cfgPath, clihelp.T("not found", "topilmadi"))
		issues++
	} else {
		fmt.Printf("  %s: %s\n", clihelp.T("config file", "config fayli"), cfgPath)
		cfg, err := config.Load()
		if err != nil {
			fmt.Printf("  %s: %v\n", clihelp.T("config parse", "config ni ajratib olish"), err)
			issues++
		} else {
			fmt.Printf("    %s: %s\n", clihelp.T("skill_dir", "qobiliyat_katalogi"), cfg.SkillDir)
			if cfg.Database.DSN != "" {
				fmt.Printf("    %s: %s\n", clihelp.T("database.dsn", "baza_dsn"), config.Redact(cfg.Database.DSN))
			} else if cfg.Database.Host != "" {
				fmt.Printf("    %s: %s:%d/%s\n", clihelp.T("database", "baza"), cfg.Database.Host, cfg.Database.Port, cfg.Database.DBName)
			}
		}
	}

	// DSN
	dsn, dsnSource, dsnErr := config.PostgresDSN()
	if dsnErr != nil {
		fmt.Printf("  %s: %v\n", clihelp.T("postgres DSN", "postgres DSN"), dsnErr)
		issues++
	} else {
		fmt.Printf("  %s: %s (source: %s)\n", clihelp.T("postgres DSN", "postgres DSN"), config.Redact(dsn), dsnSource)
	}

	// Key dir
	keyDir := config.KeyDir()
	_, keyStatErr := os.Stat(keyDir)
	if keyStatErr != nil {
		fmt.Printf("  %s: %s (%v)\n", clihelp.T("key directory", "katalog kalitlari"), keyDir, keyStatErr)
		issues++
	} else {
		fmt.Printf("  %s: %s\n", clihelp.T("key directory", "katalog kalitlari"), keyDir)
	}

	// CAPTCHA solver / TOTP auto-solve configuration for the shared browser.
	if solver, err := captcha.NewFromEnv(); err != nil {
		fmt.Printf("  %s: %v\n", clihelp.T("captcha solver", "captcha yechim"), err)
		issues++
	} else if solver != nil {
		fmt.Printf("  %s: %s (auto-solve enabled)\n", clihelp.T("captcha solver", "captcha yechim"), os.Getenv("ARTEX_CAPTCHA_SOLVER"))
	} else {
		fmt.Printf("  %s: not configured (operator handoff)\n", clihelp.T("captcha solver", "captcha yechim"))
	}
	if _, err := totp.NewStore(totpSecretsPath()); err != nil {
		fmt.Printf("  %s: %v\n", clihelp.T("TOTP secrets", "TOTP maxflorlar"), err)
		issues++
	} else {
		fmt.Printf("  %s: %s\n", clihelp.T("TOTP secrets", "TOTP maxflorlar"), totpSecretsPath())
	}

	fmt.Println()
	if issues > 0 {
		fmt.Printf(clihelp.T("Found %d issue(s).\n", "%d ta muammo topildi.\n"), issues)
		return 1
	}
	fmt.Println(clihelp.T("All checks passed.", "Barcha tekshiruvlar muvaffaqiyatli o'tdi."))
	return 0
}

// runTools lists available agent tools.
func runTools(args []string) int {
	fmt.Println(clihelp.T("=== ARTEX Tools ===", "=== ARTEX Vositalar ==="))
	fmt.Println()
	fmt.Println(clihelp.T("The following tools are available to ARTEX agents:", "Quyidagi vositalar ARTEX agentlari uchun mavjud:"))
	fmt.Println()
	// Tool names are defined in agent/tools.go. We list the well-known ones.
	tools := []struct {
		name string
		desc string
	}{
		{"bash", clihelp.T("Run shell commands (isolated)", "Shell buyruqlarini bajarish (izolyatsiyalangan)")},
		{"web_search", clihelp.T("Search the web", "Veb qidiruv")},
		{"http_request", clihelp.T("Make HTTP requests", "HTTP so'rovlar yuborish")},
		{"file_read", clihelp.T("Read files", "Fayllarni o'qish")},
		{"file_write", clihelp.T("Write files", "Fayllarni yozish")},
		{"mcp_client", clihelp.T("Connect to MCP servers", "MCP serverlariga ulanish")},
	}
	for _, t := range tools {
		fmt.Printf("  %-20s  %s\n", t.name, t.desc)
	}
	fmt.Println()
	fmt.Println(clihelp.T("Use 'artex server' to start the backend with tool support.", "Vosita qo'llab-quvvatlash bilan backendni ishga tushirish uchun 'artex server' ni ishga tushiring."))
	return 0
}

// readLine reads a single line from stdin.
// totpSecretsPath returns the TOTP secrets file: ARTEX_TOTP_SECRETS or the
// default data dir next to the config, matching newAutoSolveConfig's default.
func totpSecretsPath() string {
	if v := strings.TrimSpace(os.Getenv("ARTEX_TOTP_SECRETS")); v != "" {
		return v
	}
	return filepath.Join(config.BaseDir(), "data", "totp-secrets.enc")
}

// runTotp manages the shared browser's TOTP secrets (RFC 6238) used for
// automatic 2FA. Secrets are stored encrypted under the app key.
func runTotp(args []string) int {
	if len(args) == 0 {
		fmt.Println(clihelp.T("Usage: artex totp <add|list|remove|code> [args]", "Foydalanish: artex totp <add|list|remove|code> [argumentlar]"))
		return 2
	}
	store, err := totp.NewStore(totpSecretsPath())
	if err != nil {
		fmt.Fprintf(os.Stderr, "artex totp: %v\n", err)
		return 1
	}
	switch args[0] {
	case "add":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, clihelp.T("Usage: artex totp add <host> <base32-secret> [issuer]", "Foydalanish: artex totp add <host> <base32-secret> [issuer]"))
			return 2
		}
		issuer := ""
		if len(args) > 3 {
			issuer = args[3]
		}
		if err := store.Add(args[1], args[2], issuer); err != nil {
			fmt.Fprintf(os.Stderr, "artex totp add: %v\n", err)
			return 1
		}
		fmt.Printf("Added TOTP secret for %s.\n", args[1])
		return 0
	case "list":
		entries := store.List()
		if len(entries) == 0 {
			fmt.Println("No TOTP secrets stored.")
			return 0
		}
		show := false
		for _, a := range args[1:] {
			if a == "--show" {
				show = true
			}
		}
		hosts := make([]string, 0, len(entries))
		for h := range entries {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		for _, h := range hosts {
			e := entries[h]
			secret := e.Secret
			if !show {
				if len(secret) > 8 {
					secret = secret[:4] + "…" + secret[len(secret)-2:]
				} else {
					secret = "(hidden)"
				}
			}
			issuer := e.Issuer
			if issuer == "" {
				issuer = "-"
			}
			fmt.Printf("  %-40s issuer=%-20s secret=%s\n", h, issuer, secret)
		}
		return 0
	case "remove":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, clihelp.T("Usage: artex totp remove <host>", "Foydalanish: artex totp remove <host>"))
			return 2
		}
		if err := store.Remove(args[1]); err != nil {
			fmt.Fprintf(os.Stderr, "artex totp remove: %v\n", err)
			return 1
		}
		fmt.Printf("Removed TOTP secret for %s.\n", args[1])
		return 0
	case "code":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, clihelp.T("Usage: artex totp code <host>", "Foydalanish: artex totp code <host>"))
			return 2
		}
		code, _, ok, err := store.Code(args[1], time.Now())
		if err != nil {
			fmt.Fprintf(os.Stderr, "artex totp code: %v\n", err)
			return 1
		}
		if !ok {
			fmt.Fprintf(os.Stderr, "no TOTP secret for %s\n", args[1])
			return 1
		}
		fmt.Println(code)
		return 0
	default:
		fmt.Fprintf(os.Stderr, clihelp.T("unknown totp subcommand: %s\n", "nomalum totp buyrug'i: %s\n"), args[0])
		return 2
	}
}

func readLine() string {
	var line string
	fmt.Scanln(&line)
	return strings.TrimSpace(line)
}

// i64s formats an int64 as a string.
func i64s(v int64) string {
	return strconv.FormatInt(v, 10)
}

// runRotateSecrets atomically re-encrypts database secrets from oldPath to
// newPath and increments auth.password_version to invalidate active sessions.
func runRotateSecrets(oldPath, newPath string) int {
	if strings.TrimSpace(oldPath) == "" || strings.TrimSpace(newPath) == "" {
		slog.Error("[rotate-secrets] both -rotate-old-secret-file and -rotate-new-secret-file are required")
		return 2
	}
	oldRaw, err := os.ReadFile(oldPath)
	if err != nil {
		slog.Error("[rotate-secrets] read old secret key failed", "path", oldPath, "err", err)
		return 1
	}
	newRaw, err := os.ReadFile(newPath)
	if err != nil {
		slog.Error("[rotate-secrets] read new secret key failed", "path", newPath, "err", err)
		return 1
	}
	oldKey, err := db.ParseSecretKey(string(oldRaw))
	if err != nil {
		slog.Error("[rotate-secrets] invalid old secret key", "err", err)
		return 1
	}
	newKey, err := db.ParseSecretKey(string(newRaw))
	if err != nil {
		slog.Error("[rotate-secrets] invalid new secret key", "err", err)
		return 1
	}
	dsn, _, err := config.PostgresDSN()
	if err != nil {
		slog.Error("[rotate-secrets] database DSN unavailable", "err", err)
		return 1
	}
	pg, err := db.Open(dsn)
	if err != nil {
		slog.Error("[rotate-secrets] open database failed", "err", err)
		return 1
	}
	defer pg.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rotated, pwdVer, err := pg.RotateSecretKey(ctx, oldKey, newKey, true)
	if err != nil {
		slog.Error("[rotate-secrets] database secret rotation failed", "err", err)
		return 1
	}
	slog.Info("[rotate-secrets] completed", "rotated_values", rotated, "auth_password_version", pwdVer)
	return 0
}

// runExportEgressGuardScope prints the egress-guard allowlist derived from the
// operator-approved task scope. Nothing is written to out unless the whole
// export succeeded, so a failed run cannot hand the caller a partial list.
func runExportEgressGuardScope(tasksCSV string, out io.Writer) int {
	var taskIDs []int64
	for _, part := range strings.Split(tasksCSV, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id, err := strconv.ParseInt(part, 10, 64)
		if err != nil || id <= 0 {
			slog.Error("[egress-guard-export] invalid task id in -export-egress-guard-tasks", "value", part)
			return 2
		}
		taskIDs = append(taskIDs, id)
	}
	if strings.TrimSpace(tasksCSV) != "" && len(taskIDs) == 0 {
		slog.Error("[egress-guard-export] -export-egress-guard-tasks names no task")
		return 2
	}
	dsn, _, err := config.PostgresDSN()
	if err != nil {
		slog.Error("[egress-guard-export] database DSN unavailable", "err", err)
		return 1
	}
	pg, err := db.Open(dsn)
	if err != nil {
		slog.Error("[egress-guard-export] open database failed", "err", err)
		return 1
	}
	defer pg.Close()

	scope, err := server.ExportEgressGuardScope(pg, taskIDs)
	if err != nil {
		slog.Error("[egress-guard-export] export failed, nothing written", "err", err)
		return 1
	}
	if err := scope.Render(out); err != nil {
		slog.Error("[egress-guard-export] write failed", "err", err)
		return 1
	}
	return 0
}

func main() {
	// Started as the Bash shim or as an MCP drop command: drop the identity and exec
	// the real program. It returns only for an ordinary start.
	server.RunExecShimIfRequested(os.Args)
	// Before any listener or child exists: keep the secrets out of /proc/<pid>/environ.
	server.SealProcessEnv()

	// No arguments: show banner + help, then start the server (backward compatible).
	if len(os.Args) == 1 {
		printHelp()
		os.Exit(runServer(os.Args[1:]))
	}

	first := os.Args[1]
	switch first {
	case "--version", "-v":
		fmt.Printf("artex %s\n", version)
		if revision != "" {
			fmt.Printf("revision: %s\n", revision)
		}
		os.Exit(0)
	case "--help", "-h", "help":
		printHelp()
		os.Exit(0)
	case "server":
		os.Exit(runServer(os.Args[2:]))
	case "model":
		os.Exit(runModel(os.Args[2:]))
	case "config":
		os.Exit(runConfig(os.Args[2:]))
	case "setup":
		os.Exit(runSetup(os.Args[2:]))
	case "doctor":
		os.Exit(runDoctor(os.Args[2:]))
	case "tools":
		os.Exit(runTools(os.Args[2:]))
	case "totp":
		os.Exit(runTotp(os.Args[2:]))
	default:
		fmt.Fprintf(os.Stderr, clihelp.T("unknown command: %s\nRun 'artex --help' for usage.\n", "nomalum buyruq: %s\nFoydalanish uchun 'artex --help' ni bajaring.\n"), first)
		os.Exit(2)
	}
}
