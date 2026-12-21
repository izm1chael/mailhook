package scanners

import (
	"bytes"
	"context"
	"io"
	"strings"

	"github.com/richardlehane/mscfb"

	"github.com/izm1chael/mailhook/pipeline"
)

// Bounds for OneNote (.one) inspection. A .one file is an OLE2 compound file,
// so every stream read is capped independently of the attachment size.
const (
	oneNoteScanByteLimit   = 32 << 20 // max attachment bytes inspected
	oneNoteMaxStreams      = 512      // max CFB directory entries walked
	oneNoteStreamByteLimit = 8 << 20  // max bytes read from one stream
)

// oneNoteAttachment reports whether an attachment is a OneNote section.
func oneNoteAttachment(att pipeline.Attachment) bool {
	if strings.EqualFold(strings.TrimSpace(att.Extension), ".one") {
		return true
	}
	for _, mt := range []string{att.DetectedType, att.ContentType} {
		if strings.Contains(strings.ToLower(mt), "onenote") {
			return true
		}
	}
	return false
}

// inspectOneNote walks the CFB streams of a OneNote file, flagging script-like
// streams, embedded objects and executable content found by magic bytes.
func inspectOneNote(ctx context.Context, filename string, raw []byte, findings *[]ArchiveSignal, seen map[string]struct{}) {
	defer func() { _ = recover() }() // a hostile CFB must never crash the scanner
	if ctx.Err() != nil {
		return
	}
	data := raw
	if len(data) > oneNoteScanByteLimit {
		data = data[:oneNoteScanByteLimit]
	}
	r, err := mscfb.New(bytes.NewReader(data))
	if err != nil {
		archiveAddSignal(findings, seen, ArchiveSignal{
			Filename: filename, Token: archiveTokenMalformed,
			Detail: "OneNote compound file cannot be parsed",
		})
		return
	}
	for streams := 0; ; streams++ {
		if ctx.Err() != nil || len(*findings) >= archiveMaxSignals || streams >= oneNoteMaxStreams {
			return
		}
		entry, err := r.Next()
		if err != nil || entry == nil {
			return // io.EOF or a truncated chain: keep what was found
		}
		if entry.FileInfo().IsDir() {
			continue
		}
		name := entry.Name
		lower := strings.ToLower(name)
		body, _ := io.ReadAll(io.LimitReader(entry, oneNoteStreamByteLimit))
		add := func(token, detail string) {
			archiveAddSignal(findings, seen, ArchiveSignal{
				Filename: filename, Token: token, Member: name, Size: int64(len(body)), Detail: detail,
			})
		}
		if oneNoteScriptName(lower) {
			detail := "script-like OneNote stream: " + truncateArchiveName(name)
			if marker := oneNoteScriptMarker(body); marker != "" {
				detail += " (contains " + marker + ")"
			}
			add(archiveTokenOneNoteScript, detail)
		}
		if oneNoteObjectName(lower) {
			add(archiveTokenOneNoteObject, "embedded object stream: "+truncateArchiveName(name))
		}
		if kind, ok := archiveSniffExecutable(body); ok {
			add(archiveTokenOneNoteExe, "embedded "+kind+" in OneNote stream "+truncateArchiveName(name))
		}
		if bytes.HasPrefix(body, oleCompoundMagic) {
			add(archiveTokenOneNoteObject, "embedded OLE object in OneNote stream "+truncateArchiveName(name))
		}
	}
}

// oneNoteScriptName reports whether a stream name marks script or macro data.
func oneNoteScriptName(name string) bool {
	for _, part := range []string{"script", "macro", "vba", "javascript"} {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}

// oneNoteObjectName reports whether a stream name marks an embedded object.
func oneNoteObjectName(name string) bool {
	for _, part := range []string{"embed", "object", "ole10native", "package", "attachment"} {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}

// oneNoteScriptMarker returns a short script marker found in a stream.
func oneNoteScriptMarker(body []byte) string {
	for _, marker := range []string{"CreateObject", "WScript.Shell", "powershell", "cmd.exe", "javascript:", "AutoOpen"} {
		if attachIndexFold(body, marker) >= 0 || attachIndexUTF16LE(body, marker) >= 0 {
			return marker
		}
	}
	return ""
}
