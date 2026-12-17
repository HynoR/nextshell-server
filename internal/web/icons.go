package web

import (
	"html/template"
	"strconv"
	"strings"
	"time"
)

// The panel's line icons, drawn in the text's colour; inline, since the pages load nothing else.
var iconPaths = map[string]string{
	"host":   `<rect x="2" y="2.5" width="12" height="4.5" rx="1.2"/><rect x="2" y="9" width="12" height="4.5" rx="1.2"/><path d="M4.7 4.8h.01M4.7 11.2h.01"/>`,
	"key":    `<circle cx="5" cy="5.5" r="2.8"/><path d="M7.2 7.5l5.8 5.7M10.5 10.8l1.6-1.6"/>`,
	"cred":   `<rect x="3" y="7" width="10" height="6.5" rx="1.2"/><path d="M5.2 7V5a2.8 2.8 0 0 1 5.6 0v2"/>`,
	"proxy":  `<circle cx="3.6" cy="8" r="1.7"/><circle cx="12.2" cy="3.8" r="1.7"/><circle cx="12.2" cy="12.2" r="1.7"/><path d="M5.1 7.2l5.6-2.7M5.1 8.8l5.6 2.7"/>`,
	"cmd":    `<rect x="2" y="2.8" width="12" height="10.4" rx="1.5"/><path d="M4.6 6l2 2-2 2M8.4 10.2h3"/>`,
	"space":  `<path d="M2 5l6-3 6 3-6 3zM2 8l6 3 6-3M2 11l6 3 6-3"/>`,
	"user":   `<circle cx="8" cy="5.2" r="2.7"/><path d="M2.8 13.8c.4-2.8 2.4-4.2 5.2-4.2s4.8 1.4 5.2 4.2"/>`,
	"log":    `<path d="M8 4.5V8l2.4 1.5"/><circle cx="8" cy="8" r="5.8"/>`,
	"folder": `<path d="M2 4h4l1.5 1.7H14v7.3H2z"/>`,
	"search": `<circle cx="7" cy="7" r="4.2"/><path d="M10.2 10.2L14 14"/>`,
	"down":   `<path d="M4.5 6.5L8 10l3.5-3.5"/>`,
	"right":  `<path d="M6.5 4.5L10 8l-3.5 3.5"/>`,
	"left":   `<path d="M9.5 4.5L6 8l3.5 3.5"/>`,
	"menu":   `<path d="M2.5 4.5h11M2.5 8h11M2.5 11.5h11"/>`,
	"more":   `<path d="M3.5 8h.01M8 8h.01M12.5 8h.01" stroke-width="2"/>`,
	"warn":   `<path d="M8 2.2L14.4 13.4H1.6zM8 6.4v3.2M8 11.5h.01"/>`,
	"x":      `<path d="M4 4l8 8M12 4l-8 8"/>`,
	"copy":   `<rect x="5.5" y="5.5" width="8" height="8" rx="1.2"/><path d="M10.5 5.5v-3h-8v8h3"/>`,
	"shield": `<path d="M8 1.8l5 1.9v3.9c0 3.2-2 5.5-5 6.6-3-1.1-5-3.4-5-6.6V3.7z"/>`,
	"check":  `<path d="M3.5 8.5l3 3 6-7"/>`,
	"finger": `<path d="M4 12.5c.8-1.3 1-2.7 1-4.5a3 3 0 0 1 6 0c0 2-.1 3.7-.8 5.5M8 8c0 2.4-.2 4.2-1.2 6M2.5 9.5V8a5.5 5.5 0 0 1 11 0v2"/>`,
	"out":    `<path d="M6.5 2.5h-4v11h4M10 5l3 3-3 3M13 8H6"/>`,
}

func icon(name string) template.HTML {
	return template.HTML(`<svg class="i" viewBox="0 0 16 16" aria-hidden="true">` + iconPaths[name] + `</svg>`)
}

// num writes a count with thousands separators.
func num(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// when is a log entry's time, by the server's clock: 今天 18:57, 昨天 …, then the date.
func when(ts string) string { return whenAt(ts, time.Now()) }

func whenAt(ts string, now time.Time) string {
	t, e := time.Parse("2006-01-02T15:04:05.000Z", ts)
	if e != nil {
		return ts
	}
	t, now = t.Local(), now.Local()
	day := func(t time.Time) string { return t.Format("2006-01-02") }
	switch {
	case day(t) == day(now):
		return "今天 " + t.Format("15:04")
	case day(t) == day(now.AddDate(0, 0, -1)):
		return "昨天 " + t.Format("15:04")
	case t.Year() == now.Year():
		return t.Format("01-02 15:04")
	}
	return t.Format("2006-01-02 15:04")
}

// day is when without the time: 今天, 昨天, 12-03, …
func day(ts string) string {
	w := when(ts)
	if i := strings.LastIndex(w, " "); i > 0 {
		return w[:i]
	}
	return w
}
