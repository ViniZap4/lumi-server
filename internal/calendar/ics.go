package calendar

// RFC 5545 writer for the calendar feed (docs/SPEC-DATES.md §6). Only
// what the feed needs: VEVENTs (all-day or timed in UTC), RRULE and a
// display VALARM. Lines end in CRLF and fold at 75 octets without
// splitting a UTF-8 sequence; TEXT values escape \ ; , and newlines.

import (
	"strings"
	"time"
	"unicode/utf8"
)

// Event is one VEVENT.
type Event struct {
	UID     string
	Summary string
	URL     string
	AllDay  bool
	// Start/End: all-day events use the date part (End exclusive);
	// timed events are converted to UTC.
	Start, End time.Time
	RRule      string
	Alarm      *time.Time
}

// Calendar is one VCALENDAR.
type Calendar struct {
	Name     string
	Timezone string // X-WR-TIMEZONE hint; times are written in UTC
	Stamp    time.Time
	Events   []Event
}

// escapeText escapes a TEXT value (RFC 5545 §3.3.11).
func escapeText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	r := strings.NewReplacer(`\`, `\\`, ";", `\;`, ",", `\,`, "\n", `\n`)
	return r.Replace(s)
}

// fold splits a content line into 75-octet lines (RFC 5545 §3.1).
func fold(line string) string {
	if len(line) <= 75 {
		return line + "\r\n"
	}
	var b strings.Builder
	limit := 75
	for len(line) > 0 {
		n := 0
		for n < len(line) {
			_, size := utf8.DecodeRuneInString(line[n:])
			if n+size > limit {
				break
			}
			n += size
		}
		b.WriteString(line[:n])
		b.WriteString("\r\n")
		line = line[n:]
		if len(line) > 0 {
			b.WriteByte(' ')
			limit = 74
		}
	}
	return b.String()
}

func utc(t time.Time) string  { return t.UTC().Format("20060102T150405Z") }
func date(t time.Time) string { return t.Format("20060102") }

// Bytes renders the calendar.
func (c Calendar) Bytes() []byte {
	var b strings.Builder
	w := func(s string) { b.WriteString(fold(s)) }
	w("BEGIN:VCALENDAR")
	w("VERSION:2.0")
	w("PRODID:-//lumi//lumi-server//PT-BR")
	w("CALSCALE:GREGORIAN")
	w("METHOD:PUBLISH")
	w("X-WR-CALNAME:" + escapeText(c.Name))
	if c.Timezone != "" {
		w("X-WR-TIMEZONE:" + c.Timezone)
	}
	w("REFRESH-INTERVAL;VALUE=DURATION:PT1H")
	w("X-PUBLISHED-TTL:PT1H")
	for _, e := range c.Events {
		w("BEGIN:VEVENT")
		w("UID:" + e.UID)
		w("DTSTAMP:" + utc(c.Stamp))
		if e.AllDay {
			w("DTSTART;VALUE=DATE:" + date(e.Start))
			w("DTEND;VALUE=DATE:" + date(e.End))
			w("TRANSP:TRANSPARENT")
		} else {
			w("DTSTART:" + utc(e.Start))
			w("DTEND:" + utc(e.End))
		}
		w("SUMMARY:" + escapeText(e.Summary))
		if e.URL != "" {
			w("URL:" + e.URL)
		}
		if e.RRule != "" {
			w("RRULE:" + e.RRule)
		}
		if e.Alarm != nil {
			w("BEGIN:VALARM")
			w("ACTION:DISPLAY")
			w("DESCRIPTION:" + escapeText(e.Summary))
			w("TRIGGER;VALUE=DATE-TIME:" + utc(*e.Alarm))
			w("END:VALARM")
		}
		w("END:VEVENT")
	}
	w("END:VCALENDAR")
	return []byte(b.String())
}
