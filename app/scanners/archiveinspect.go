package scanners

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/izm1chael/mailhook/pipeline"
)

type ArchiveInspect struct{ enabled atomic.Bool }
type ArchiveSignal struct {
	Filename string `json:"filename"`
	Type     string `json:"type"`
	Detail   string `json:"detail"`
}

func NewArchiveInspect() *ArchiveInspect {
	s := &ArchiveInspect{}
	s.enabled.Store(true)
	return s
}
func (s *ArchiveInspect) Name() string      { return "archiveinspect" }
func (s *ArchiveInspect) IsEnabled() bool   { return s.enabled.Load() }
func (s *ArchiveInspect) SetEnabled(v bool) { s.enabled.Store(v) }
func (s *ArchiveInspect) Scan(_ context.Context, e *pipeline.Email) pipeline.ScanResult {
	if !s.enabled.Load() {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "skip", Detail: "disabled"}
	}
	var signals []ArchiveSignal
	for _, att := range e.Attachments {
		if strings.ToLower(att.Extension) != ".zip" && att.ContentType != "application/zip" && att.DetectedType != "application/zip" {
			continue
		}
		zr, err := zip.NewReader(bytes.NewReader(att.Raw), int64(len(att.Raw)))
		if err != nil {
			signals = append(signals, ArchiveSignal{att.Filename, "malformed_archive", "ZIP archive cannot be parsed"})
			continue
		}
		if len(zr.File) > 2000 {
			signals = append(signals, ArchiveSignal{att.Filename, "archive_bomb", "archive contains more than 2000 entries"})
		}
		var expanded uint64
		for _, f := range zr.File {
			if f.UncompressedSize64 > ^uint64(0)-expanded {
				signals = append(signals, ArchiveSignal{att.Filename, "archive_bomb", "archive declares an overflowing expanded size"})
				expanded = ^uint64(0)
				break
			}
			expanded += f.UncompressedSize64
			if f.Flags&0x1 != 0 {
				signals = append(signals, ArchiveSignal{att.Filename, "encrypted_archive", "password-protected ZIP member: " + f.Name})
				break
			}
			ext := strings.ToLower(filepath.Ext(f.Name))
			if dangerousArchiveExt(ext) {
				signals = append(signals, ArchiveSignal{att.Filename, "dangerous_archive_member", "archive contains " + ext + " member: " + f.Name})
			}
		}
		if expanded > 500*1024*1024 || (len(att.Raw) > 0 && expanded > uint64(len(att.Raw))*250) {
			signals = append(signals, ArchiveSignal{att.Filename, "archive_bomb", fmt.Sprintf("archive expands to %d bytes", expanded)})
		}
	}
	if len(signals) == 0 {
		return pipeline.ScanResult{Scanner: s.Name(), Verdict: "clean", Detail: "no risky archive indicators"}
	}
	b, _ := json.Marshal(signals)
	score := 35.0
	for _, v := range signals {
		if v.Type == "dangerous_archive_member" || v.Type == "archive_bomb" {
			score = 65
			break
		}
	}
	return pipeline.ScanResult{Scanner: s.Name(), Verdict: "suspicious", Score: score, Detail: signals[0].Detail, Matches: b}
}
func dangerousArchiveExt(ext string) bool {
	switch ext {
	case ".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".js", ".jse", ".vbs", ".vbe", ".hta", ".lnk", ".iso", ".img":
		return true
	}
	return false
}
