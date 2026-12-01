//go:build windows

package main

import (
	"fmt"

	"github.com/vulnix0x4/a-better-antivirus/internal/appapi"
)

// confirmAction asks the user outside WebView2 via a native elevated dialog.
// Replaced in tests.
var confirmAction = confirmBox

// needsNativeConfirm reports whether an action weakens protection, trusts or
// unfreezes a caught program, modifies destructive settings, reveals secrets, or
// uninstalls ABA, and therefore must be confirmed outside the medium-integrity
// WebView2 renderer (see docs/app-phase0.md).
func needsNativeConfirm(kind, id, arg string) (title, text string, need bool) {
	switch kind {
	case appapi.ActUninstall:
		return "Confirm uninstall", "Uninstall A Better Antivirus and remove its service and baits?", true
	case appapi.ActTrust:
		return "Confirm trust", fmt.Sprintf("Permanently trust the program from alert %s and let it run?", id), true
	case appapi.ActResume:
		return "Confirm resume", fmt.Sprintf("Unfreeze and resume the program from alert %s?", id), true
	case appapi.ActRelease:
		return "Confirm network release", "Lift network isolation and restore internet access?", true
	case appapi.ActIgnoreAdd:
		return "Confirm ignore rule", fmt.Sprintf("Add a permanent ignore rule (%s)?", arg), true
	case appapi.ActLearnDays, appapi.ActLearnTrust:
		return "Confirm learning change", fmt.Sprintf("Apply learning mode change (%s %s)?", kind, arg), true
	case appapi.ActPreset:
		return "Confirm response preset", fmt.Sprintf("Change protection preset to %q?", arg), true
	case appapi.ActResponses:
		return "Confirm response rules", "Change ABA's response actions?", true
	case appapi.ActBaitRemove:
		return "Confirm bait removal", fmt.Sprintf("Remove bait %q?", id), true
	case appapi.ActPhoneOff:
		return "Confirm phone alerts off", "Turn off phone alerts?", true
	case appapi.ActPhoneReveal:
		return "Confirm reveal secret", "Show the phone alert secret on screen?", true
	case appapi.ActClipboardKey:
		return "Confirm reveal key", "Show the clipboard bait wallet private key on screen?", true
	case appapi.ActUpdateChannel:
		return "Confirm update channel", fmt.Sprintf("Switch update channel to %q?", arg), true
	case appapi.ActUpdate:
		return "Confirm update", "Download and install an ABA update now?", true
	case appapi.ActNetShieldAllow:
		return "Confirm NetShield allow", fmt.Sprintf("Allow %q through NetShield?", arg), true
	case appapi.ActUndoEvery, appapi.ActUndoKeep, appapi.ActUndoCap:
		return "Confirm undo setting", fmt.Sprintf("Change ransomware undo setting (%s=%s)?", kind, arg), true
	case appapi.ActUndoRestore:
		return "Confirm file restore", fmt.Sprintf("Restore files from snapshot for alert %s?", id), true
	case appapi.ActInstant, appapi.ActClipboard, appapi.ActMiners, appapi.ActRecorder,
		appapi.ActRecent, appapi.ActAutoUpdate, appapi.ActNetShield, appapi.ActNetShieldList, appapi.ActUndo:
		if arg == "off" {
			return "Confirm turn off protection", fmt.Sprintf("Turn off %s?", kind), true
		}
		return "", "", false
	case appapi.ActNetShieldPause:
		if arg != "off" {
			return "Confirm pause NetShield", fmt.Sprintf("Pause NetShield for %s minutes?", arg), true
		}
		return "", "", false
	default:
		return "", "", false
	}
}
