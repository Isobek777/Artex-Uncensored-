// Package visual generates visual explanations, image markup, and interactive demos.
package visual

import (
	"bytes"
	"fmt"
	"html"
	"strings"
)

// Node is a diagram node.
type Node struct {
	ID    string  `json:"id"`
	Label string  `json:"label"`
	Shape string  `json:"shape,omitempty"` // circle, rect, diamond
	X     float64 `json:"x"`
	Y     float64 `json:"y"`
}

// Edge is a directed diagram edge.
type Edge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label,omitempty"`
}

// Diagram is a graph layout that renders to SVG and ASCII.
type Diagram struct {
	Title  string `json:"title"`
	Nodes  []Node `json:"nodes"`
	Edges  []Edge `json:"edges"`
	Width  int    `json:"width"`
	Height int    `json:"height"`
}

// SVG renders the diagram as SVG markup.
func (d Diagram) SVG() []byte {
	w := d.Width
	if w <= 0 {
		w = 640
	}
	h := d.Height
	if h <= 0 {
		h = 400
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">`, w, h, w, h)
	b.WriteString(`<style>.node-label{font:12px sans-serif;fill:#111}.edge-label{font:11px sans-serif;fill:#444}</style>`)
	positions := make(map[string]Node, len(d.Nodes))
	for i, n := range d.Nodes {
		x, y := n.X, n.Y
		if x == 0 && y == 0 && len(d.Nodes) > 1 {
			x = float64(80 + (i%5)*120)
			y = float64(80 + (i%4)*100)
			n.X, n.Y = x, y
		}
		positions[n.ID] = n
	}
	b.WriteString(`<defs><marker id="arrow" markerWidth="10" markerHeight="10" refX="9" refY="3" orient="auto" markerUnits="strokeWidth"><path d="M0,0 L0,6 L9,3 z" fill="#666"/></marker></defs>`)
	for _, e := range d.Edges {
		from, ok := positions[e.From]
		if !ok {
			continue
		}
		to, ok := positions[e.To]
		if !ok {
			continue
		}
		fmt.Fprintf(&b, `<line x1="%g" y1="%g" x2="%g" y2="%g" stroke="#666" stroke-width="1.5" marker-end="url(#arrow)"/>`, from.X, from.Y, to.X, to.Y)
		if e.Label != "" {
			fmt.Fprintf(&b, `<text x="%g" y="%g" class="edge-label">%s</text>`, (from.X+to.X)/2, (from.Y+to.Y)/2-4, html.EscapeString(e.Label))
		}
	}
	for _, n := range d.Nodes {
		switch strings.ToLower(n.Shape) {
		case "diamond":
			fmt.Fprintf(&b, `<polygon points="%g,%g %g,%g %g,%g %g,%g" fill="#e8f0fe" stroke="#1a73e8" stroke-width="1.5"/>`, n.X, n.Y-30, n.X+40, n.Y, n.X, n.Y+30, n.X-40, n.Y)
		case "rect":
			fmt.Fprintf(&b, `<rect x="%g" y="%g" width="80" height="40" rx="6" fill="#e8f0fe" stroke="#1a73e8" stroke-width="1.5"/>`, n.X-40, n.Y-20)
		default:
			fmt.Fprintf(&b, `<circle cx="%g" cy="%g" r="28" fill="#e8f0fe" stroke="#1a73e8" stroke-width="1.5"/>`, n.X, n.Y)
		}
		fmt.Fprintf(&b, `<text x="%g" y="%g" text-anchor="middle" class="node-label">%s</text>`, n.X, n.Y+4, html.EscapeString(n.Label))
	}
	b.WriteString(`</svg>`)
	return b.Bytes()
}

// ASCII renders a simple box-drawing summary.
func (d Diagram) ASCII() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", d.Title)
	for _, e := range d.Edges {
		fmt.Fprintf(&b, "%s --%s--> %s\n", e.From, e.Label, e.To)
	}
	if len(d.Edges) == 0 {
		for _, n := range d.Nodes {
			fmt.Fprintf(&b, "[%s] %s\n", n.ID, n.Label)
		}
	}
	return b.String()
}

// Box is a labeled region on an image.
type Box struct {
	X     float64 `json:"x"`
	Y     float64 `json:"y"`
	W     float64 `json:"w"`
	H     float64 `json:"h"`
	Label string  `json:"label"`
	Color string  `json:"color,omitempty"`
}

// Arrow points from one coordinate to another.
type Arrow struct {
	X1    float64 `json:"x1"`
	Y1    float64 `json:"y1"`
	X2    float64 `json:"x2"`
	Y2    float64 `json:"y2"`
	Label string  `json:"label,omitempty"`
}

// Label places text at a coordinate.
type Label struct {
	X    float64 `json:"x"`
	Y    float64 `json:"y"`
	Text string  `json:"text"`
}

// Annotation marks up an existing image without modifying it.
type Annotation struct {
	Image  string  `json:"image"`
	Boxes  []Box   `json:"boxes,omitempty"`
	Arrows []Arrow `json:"arrows,omitempty"`
	Labels []Label `json:"labels,omitempty"`
}

// SVGOverlay returns an SVG overlay with boxes, arrows, and labels.
func (a Annotation) SVGOverlay() []byte {
	var b bytes.Buffer
	b.WriteString(`<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink">`)
	if a.Image != "" {
		fmt.Fprintf(&b, `<image href="%s" width="100%%" height="100%%"/>`, html.EscapeString(a.Image))
	}
	for _, box := range a.Boxes {
		color := box.Color
		if color == "" {
			color = "#1a73e8"
		}
		fmt.Fprintf(&b, `<rect x="%g" y="%g" width="%g" height="%g" fill="none" stroke="%s" stroke-width="2"/>`, box.X, box.Y, box.W, box.H, color)
		if box.Label != "" {
			fmt.Fprintf(&b, `<text x="%g" y="%g" fill="%s" font-family="sans-serif" font-size="14">%s</text>`, box.X, box.Y-6, color, html.EscapeString(box.Label))
		}
	}
	for _, ar := range a.Arrows {
		fmt.Fprintf(&b, `<line x1="%g" y1="%g" x2="%g" y2="%g" stroke="#d93025" stroke-width="2" marker-end="url(#arrow)"/>`, ar.X1, ar.Y1, ar.X2, ar.Y2)
		if ar.Label != "" {
			fmt.Fprintf(&b, `<text x="%g" y="%g" fill="#d93025" font-family="sans-serif" font-size="14">%s</text>`, (ar.X1+ar.X2)/2, (ar.Y1+ar.Y2)/2-6, html.EscapeString(ar.Label))
		}
	}
	for _, l := range a.Labels {
		fmt.Fprintf(&b, `<text x="%g" y="%g" fill="#111" font-family="sans-serif" font-size="14">%s</text>`, l.X, l.Y, html.EscapeString(l.Text))
	}
	b.WriteString(`<defs><marker id="arrow" markerWidth="10" markerHeight="10" refX="9" refY="3" orient="auto" markerUnits="strokeWidth"><path d="M0,0 L0,6 L9,3 z" fill="#d93025"/></marker></defs>`)
	b.WriteString(`</svg>`)
	return b.Bytes()
}

// Describe returns a plain-text summary of the annotation.
func (a Annotation) Describe() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Image: %s\n", a.Image)
	for _, box := range a.Boxes {
		fmt.Fprintf(&b, "Box (%g,%g %gx%g): %s\n", box.X, box.Y, box.W, box.H, box.Label)
	}
	for _, ar := range a.Arrows {
		fmt.Fprintf(&b, "Arrow (%g,%g)->(%g,%g): %s\n", ar.X1, ar.Y1, ar.X2, ar.Y2, ar.Label)
	}
	for _, l := range a.Labels {
		fmt.Fprintf(&b, "Label (%g,%g): %s\n", l.X, l.Y, l.Text)
	}
	return b.String()
}

// Step is one step of an interactive demo.
type DemoStep struct {
	Title    string   `json:"title"`
	Body     string   `json:"body"`
	Controls []string `json:"controls,omitempty"`
}

// Demo is an interactive explanation.
type Demo struct {
	Title string     `json:"title"`
	Steps []DemoStep `json:"steps"`
}

// HTML renders the demo as a self-contained HTML page.
func (d Demo) HTML() []byte {
	var b bytes.Buffer
	b.WriteString("<!doctype html><html><head><meta charset=\"utf-8\"><title>")
	b.WriteString(html.EscapeString(d.Title))
	b.WriteString("</title><style>body{font-family:sans-serif;max-width:800px;margin:2rem auto;line-height:1.5}button{margin:.25rem .5rem .25rem 0}pre{background:#f5f5f5;padding:1rem;overflow:auto}</style></head><body>")
	fmt.Fprintf(&b, "<h1>%s</h1>", html.EscapeString(d.Title))
	for i, s := range d.Steps {
		fmt.Fprintf(&b, "<section><h2>%d. %s</h2><p>%s</p>", i+1, html.EscapeString(s.Title), html.EscapeString(s.Body))
		for _, c := range s.Controls {
			fmt.Fprintf(&b, "<button>%s</button>", html.EscapeString(c))
		}
		b.WriteString("</section>")
	}
	b.WriteString("<script>document.querySelectorAll('button').forEach(function(btn){btn.addEventListener('click',function(){alert(btn.textContent);});});</script>")
	b.WriteString("</body></html>")
	return b.Bytes()
}
