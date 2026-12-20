package util

import "testing"

func TestDangerousExtension(t *testing.T) {
	cases := []struct {
		filename string
		want     bool
	}{
		{"invoice.exe", true},
		{"invoice.exe.", true}, // Windows ignores the trailing dot
		{"invoice.exe ", true}, // ...and trailing spaces
		{"invoice.exe. . ", true},
		{"INVOICE.EXE", true},
		{"macro.docm", true},
		{"legacy.doc", true},
		{"legacy.xls", true},
		{"legacy.ppt", true},
		{"binary.xlsb", true},
		{"template.dot", true},
		{"help.chm", true},
		{"image.svg", true},
		{"page.htm", true},
		{"page.html", true},
		{"script.js", true},
		{"invoice.pdf", false},
		{"photo.png", false},
		{"notes.txt", false},
		{"archive.zip", false},
		{"invoice.exe.pdf", false},
		{"", false},
	}
	for _, tc := range cases {
		t.Run(tc.filename, func(t *testing.T) {
			if got := DangerousExtension(tc.filename); got != tc.want {
				t.Errorf("DangerousExtension(%q) = %v, want %v", tc.filename, got, tc.want)
			}
		})
	}
}
