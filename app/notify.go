package app

import (
	"log"
	"os/exec"
)

const loginNeededMessage = "AWS sign-in needs you. Click Login in the menu bar to sign in again."

// notifyUser shows a macOS notification with title and message.
func notifyUser(title, message string) {
	err := exec.Command("osascript",
		"-e", "on run argv",
		"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
		"-e", "end run",
		title, message,
	).Run()
	if err != nil {
		log.Printf("show notification: %v", err)
	}
}
