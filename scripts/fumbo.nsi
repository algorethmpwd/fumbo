; Optional NSIS installer (free NSIS). makensis scripts/fumbo.nsi
Name "Fumbo"
OutFile "fumbo-0.7.0-setup.exe"
InstallDir "$LOCALAPPDATA\Fumbo"
RequestExecutionLevel user
Section
  SetOutPath "$INSTDIR"
  File "fumbo.exe"
  File "fumbo-desktop.exe"
  CreateShortcut "$DESKTOP\Fumbo.lnk" "$INSTDIR\fumbo-desktop.exe"
SectionEnd
