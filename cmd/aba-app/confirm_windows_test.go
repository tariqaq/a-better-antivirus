//go:build windows

package main

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/appapi"
)

func TestNeedsNativeConfirm(t *testing.T) {
	mustConfirm := []struct {
		kind, id, arg string
	}{
		{appapi.ActUninstall, "", ""},
		{appapi.ActTrust, "20261201-000000-abcd", ""},
		{appapi.ActResume, "20261201-000000-abcd", ""},
		{appapi.ActRelease, "", ""},
		{appapi.ActPreset, "", "alert"},
		{appapi.ActIgnoreAdd, "", `C:\temp\a.exe`},
		{appapi.ActBaitRemove, "brave", ""},
		{appapi.ActPhoneOff, "", ""},
		{appapi.ActPhoneReveal, "", ""},
		{appapi.ActClipboardKey, "", ""},
		{appapi.ActInstant, "", "off"},
		{appapi.ActClipboard, "", "off"},
		{appapi.ActNetShield, "", "off"},
		{appapi.ActNetShieldPause, "", "15"},
		{appapi.ActUndo, "", "off"},
		{appapi.ActUndoRestore, "20261201-000000-abcd", ""},
	}
	for _, tc := range mustConfirm {
		title, text, need := needsNativeConfirm(tc.kind, tc.id, tc.arg)
		if !need || title == "" || text == "" {
			t.Errorf("needsNativeConfirm(%q, %q, %q) = (%q, %q, %v), want need=true", tc.kind, tc.id, tc.arg, title, text, need)
		}
	}

	noConfirm := []struct {
		kind, id, arg string
	}{
		{appapi.ActKill, "20261201-000000-abcd", ""},
		{appapi.ActDoctor, "", ""},
		{appapi.ActTest, "", ""},
		{appapi.ActBaitShow, "home-passwords", ""},
		{appapi.ActInstant, "", "on"},
		{appapi.ActNetShield, "", "on"},
		{appapi.ActNetShieldPause, "", "off"},
		{appapi.ActUndo, "", "on"},
		{appapi.ActUndoPreview, "20261201-000000-abcd", ""},
	}
	for _, tc := range noConfirm {
		if _, _, need := needsNativeConfirm(tc.kind, tc.id, tc.arg); need {
			t.Errorf("needsNativeConfirm(%q, %q, %q) = true, want false", tc.kind, tc.id, tc.arg)
		}
	}
}
