//go:build linux

package main

// Android'de (uygulama UID'siyle, Java'sız): dnsproxyd ile DNS ve sistem kök sertifikaları. GOOS=android
// "linux" etiketini de taşır; sıradan Linux'ta etkisizdir.
import _ "tailscale.com/feature/androidbin"
