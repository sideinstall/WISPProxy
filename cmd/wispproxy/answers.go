package main

// Pages' answers (docs/sockets.md, "Answer"): when this host's firewall
// lets nothing in, the page's checks never reach the WebRTC entry, and
// after a few seconds the page shows its answer, a line starting with
// siw-answer:. Pasted into the proxy's window (its standard input), it
// makes the entry knock on the page's addresses first.

import (
	"bufio"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"github.com/sideinstall/WISPProxy/rtc"
)

// answerHint says what to do with a page's answer.
const answerHint = "If the page shows a line starting with siw-answer, paste it here and press Enter."

// maxAnswerLine caps a line read for an answer; an answer is a few hundred
// bytes.
const maxAnswerLine = 64 << 10

// answersFrom reports whether f, standard input, may carry answers: a
// terminal or a pipe. Not /dev/null, a file or nothing at all, as a
// service has.
func answersFrom(f *os.File) bool {
	if isTerminal(f) {
		return true
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeNamedPipe != 0
}

// readAnswers reads r a line at a time until it ends or fails, handing each
// page's answer to take and noting other lines; blank lines are ignored.
// While the proxy is a background job of its terminal, reading waits for it
// to be in the foreground again.
func readAnswers(r io.Reader, take func(*rtc.Answer), note func(format string, args ...any)) {
	br := bufio.NewReader(r)
	var line strings.Builder
	for {
		chunk, err := br.ReadString('\n')
		line.WriteString(chunk)
		switch {
		case line.Len() > maxAnswerLine:
			note("that line is too long for a page's answer")
			line.Reset()
		case err == nil || errors.Is(err, io.EOF):
			takeLine(line.String(), take, note)
			line.Reset()
		}
		if err == nil {
			continue
		}
		if readPaused(err) {
			time.Sleep(time.Second)
			continue
		}
		return
	}
}

// takeLine hands a line that is an answer to take, and notes one that
// isn't.
func takeLine(text string, take func(*rtc.Answer), note func(format string, args ...any)) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	a, err := rtc.ParseAnswer(text)
	switch {
	case errors.Is(err, rtc.ErrNotAnswer):
		note("that line isn't a page's answer, which is one line starting with %s", rtc.AnswerPrefix)
	case err != nil:
		note("that answer can't be used: %v", err)
	default:
		take(a)
	}
}
