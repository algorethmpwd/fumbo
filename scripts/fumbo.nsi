; Fumbo Windows installer (free NSIS). Per-user, no admin needed.
; Build: stage fumbo.exe + fumbo-desktop.exe next to this script, then
;   makensis -DVERSION=0.8.1 scripts/fumbo.nsi
; CI (release.yml) does exactly that on the Windows runner.
!ifndef VERSION
  !define VERSION "0.8.5"
!endif
!include LogicLib.nsh
Name "Fumbo ${VERSION}"
OutFile "fumbo-${VERSION}-setup.exe"
InstallDir "$LOCALAPPDATA\Fumbo"
RequestExecutionLevel user
SetCompressor /SOLID lzma
; Fumbo icon everywhere: installer, uninstaller, shortcuts, Add/Remove.
!define MUI_ICON "fumbo.ico"
!define MUI_UNICON "fumbo.ico"
Icon "fumbo.ico"
UninstallIcon "fumbo.ico"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "Fumbo"
VIAddVersionKey "FileDescription" "Fumbo installer - free intercepting proxy and web security toolkit"
VIAddVersionKey "FileVersion" "${VERSION}"

Page directory
Page instfiles

; Close running Fumbo before writing files: a running fumbo.exe is
; locked and NSIS would fail with "Error opening file for writing".
; Existing installs upgrade silently (no folder prompt) so the old
; in-app updater launching setup.exe still feels like a silent update.
Function CloseFumbo
  nsExec::ExecToLog 'taskkill /F /IM fumbo-desktop.exe'
  nsExec::ExecToLog 'taskkill /F /IM fumbo.exe'
  Sleep 800
  ; Rename any still-locked exe aside (allowed while running).
  Rename "$INSTDIR\fumbo.exe" "$INSTDIR\fumbo.exe.old"
  Rename "$INSTDIR\fumbo-desktop.exe" "$INSTDIR\fumbo-desktop.exe.old"
  Delete "$INSTDIR\fumbo.exe.old"
  Delete "$INSTDIR\fumbo-desktop.exe.old"
FunctionEnd

Function .onInit
  ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Fumbo" "InstallLocation"
  ${If} $0 != ""
    StrCpy $INSTDIR $0
    SetSilent silent
    Call CloseFumbo
  ${EndIf}
FunctionEnd

Section "Fumbo"
  Call CloseFumbo
  SetOutPath "$INSTDIR"
  File "fumbo.exe"
  File "fumbo-desktop.exe"
  File "fumbo.ico"
  CreateDirectory "$SMPROGRAMS\Fumbo"
  CreateShortcut "$SMPROGRAMS\Fumbo\Fumbo.lnk" "$INSTDIR\fumbo-desktop.exe" "" "$INSTDIR\fumbo.ico" 0
  CreateShortcut "$SMPROGRAMS\Fumbo\Uninstall Fumbo.lnk" "$INSTDIR\uninstall.exe" "" "$INSTDIR\fumbo.ico" 0
  CreateShortcut "$DESKTOP\Fumbo.lnk" "$INSTDIR\fumbo-desktop.exe" "" "$INSTDIR\fumbo.ico" 0
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Fumbo" "DisplayName" "Fumbo ${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Fumbo" "UninstallString" "$INSTDIR\uninstall.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Fumbo" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Fumbo" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Fumbo" "DisplayIcon" "$INSTDIR\fumbo.ico"
  Delete "$INSTDIR\fumbo.exe.old"
  Delete "$INSTDIR\fumbo-desktop.exe.old"
  ${If} ${Silent}
    Exec '"$INSTDIR\fumbo-desktop.exe" --whatsnew'
  ${EndIf}
SectionEnd

Section "Uninstall"
  nsExec::ExecToLog 'taskkill /F /IM fumbo-desktop.exe'
  nsExec::ExecToLog 'taskkill /F /IM fumbo.exe'
  Sleep 800
  Delete "$SMPROGRAMS\Fumbo\Fumbo.lnk"
  Delete "$SMPROGRAMS\Fumbo\Uninstall Fumbo.lnk"
  RMDir "$SMPROGRAMS\Fumbo"
  Delete "$DESKTOP\Fumbo.lnk"
  Delete "$INSTDIR\fumbo.exe"
  Delete "$INSTDIR\fumbo-desktop.exe"
  Delete "$INSTDIR\fumbo.ico"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Fumbo"
SectionEnd
