; The elevated app and its DLLs/resources use a fixed, protected install root.
; Build: makensis /DVERSION=2.1.0 installer\byteback.nsi   (run from the repository root)
; NSIS resolves relative paths against this script's folder, hence the "..\dist" paths.

!ifndef VERSION
  !error "Pass the release version: makensis /DVERSION=2.1.0 installer\byteback.nsi"
!endif

!define APP_NAME "Byteback"
!define APP_EXE "byteback-shell.exe"
!define VAULT_AGENT_EXE "byteback-vault-agent.exe"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Byteback"

Unicode true
Name "${APP_NAME} ${VERSION}"
OutFile "..\dist\byteback-${VERSION}-win64-setup.exe"
InstallDir "$PROGRAMFILES64\Byteback"
RequestExecutionLevel admin
SetCompressor /SOLID lzma

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "FileDescription" "${APP_NAME} installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Free and open source"

Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Function .onInit
  SetRegView 64
  SetShellVarContext all
  StrCmp "$INSTDIR" "$PROGRAMFILES64\Byteback" check_root
  SetErrorLevel 1
  MessageBox MB_ICONSTOP "Byteback must be installed in Program Files." /SD IDOK
  Abort

check_root:
  ; Never reuse a pre-existing root: it may have unsafe ACLs or contain stale DLLs.
  System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR") i .r0'
  IntCmp $0 -1 install_ready
  SetErrorLevel 1
  MessageBox MB_ICONSTOP "Uninstall the existing machine-wide Byteback before installing again. If it is not installed, ask an administrator to check the existing Byteback folder in Program Files." /SD IDOK
  Abort
install_ready:
FunctionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext all
  ReadRegStr $0 HKLM "${UNINST_KEY}" "InstallLocation"
  StrCmp "$0" "$PROGRAMFILES64\Byteback" 0 unsafe
  StrCmp "$INSTDIR" "$0" 0 unsafe
  System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR") i .r0'
  IntCmp $0 -1 unsafe
  IntOp $1 $0 & 0x400 ; FILE_ATTRIBUTE_REPARSE_POINT
  IntCmp $1 0 ready
unsafe:
  SetErrorLevel 1
  MessageBox MB_ICONSTOP "Byteback could not verify the machine-wide installation path. No files were removed." /SD IDOK
  Abort
ready:
FunctionEnd

Section "Install"
  ; Create the root atomically with an administrator owner and a protected ACL.
  ; OWNER RIGHTS removes implicit WRITE_DAC when a file inherits a personal owner.
  System::Call 'advapi32::ConvertStringSecurityDescriptorToSecurityDescriptorW(w "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;RC;;;OW)", i 1, *p .r0, p 0) i .r1'
  IntCmp $1 0 install_denied
  System::Call '*(i 12, p r0, i 0) p .r2'
  StrCmp $2 0 acl_cleanup
  System::Call 'kernel32::CreateDirectoryW(w "$INSTDIR", p r2) i .r1'
  System::Free $2
  Goto descriptor_cleanup
acl_cleanup:
  StrCpy $1 0
descriptor_cleanup:
  System::Call 'kernel32::LocalFree(p r0)'
  IntCmp $1 0 install_denied
  ClearErrors
  SetOutPath "$INSTDIR"
  File /r "..\dist\byteback-${VERSION}-win64\*"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  IfErrors install_write_failed

  CreateDirectory "$SMPROGRAMS\${APP_NAME}"
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk" "$INSTDIR\${APP_EXE}"
  CreateShortcut "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk" "$INSTDIR\uninstall.exe"

  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "${APP_NAME} project"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\${APP_EXE}"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1

  ; Windows Explorer folder context menu ("Protect with Byteback Recovery Vault")
  ; Uses the lightweight asInvoker vault agent rather than the elevated GUI shell.
  WriteRegStr HKLM "Software\Classes\Directory\shell\BytebackRecoveryVault" "" "Protect with Byteback Recovery Vault"
  WriteRegStr HKLM "Software\Classes\Directory\shell\BytebackRecoveryVault" "Icon" '"$INSTDIR\${APP_EXE}",0'
  WriteRegStr HKLM "Software\Classes\Directory\shell\BytebackRecoveryVault\command" "" '"$INSTDIR\${VAULT_AGENT_EXE}" --add-vault-folder "%1"'
  Goto install_done
install_write_failed:
  RMDir /r "$INSTDIR"
  SetErrorLevel 1
  MessageBox MB_ICONSTOP "Byteback could not finish writing application files. Partial files were rolled back." /SD IDOK
  Abort
install_denied:
  SetErrorLevel 1
  MessageBox MB_ICONSTOP "Byteback could not create a protected installation directory. No application files were written." /SD IDOK
  Abort
install_done:
SectionEnd

Section "Uninstall"
  ; Stop and delete any installed BytebackVaultService before probing file locks
  ; or deleting $INSTDIR (ignore non-zero if the service was never installed).
  IfFileExists "$INSTDIR\${VAULT_AGENT_EXE}" 0 check_app_lock
  nsExec::ExecToLog '"$INSTDIR\${VAULT_AGENT_EXE}" --uninstall-service'
  Pop $0
  ClearErrors
  Sleep 200

check_app_lock:
  ; Verify neither the shell nor the vault agent is running/locked before removing shortcuts or registry state.
  IfFileExists "$INSTDIR\${APP_EXE}" 0 check_vault_lock
  System::Call 'kernel32::CreateFileW(w "$INSTDIR\${APP_EXE}", i 0x10000, i 0, p 0, i 3, i 0, p 0) p .r0'
  IntCmp $0 -1 app_in_use
  System::Call 'kernel32::CloseHandle(p r0)'

check_vault_lock:
  IfFileExists "$INSTDIR\${VAULT_AGENT_EXE}" 0 do_uninstall
  System::Call 'kernel32::CreateFileW(w "$INSTDIR\${VAULT_AGENT_EXE}", i 0x10000, i 0, p 0, i 3, i 0, p 0) p .r0'
  IntCmp $0 -1 app_in_use
  System::Call 'kernel32::CloseHandle(p r0)'

do_uninstall:
  RMDir /r "$INSTDIR"
  IfFileExists "$INSTDIR\${APP_EXE}" uninstall_incomplete
  IfFileExists "$INSTDIR\${VAULT_AGENT_EXE}" uninstall_incomplete

  Delete "$SMPROGRAMS\${APP_NAME}\${APP_NAME}.lnk"
  Delete "$SMPROGRAMS\${APP_NAME}\Uninstall ${APP_NAME}.lnk"
  RMDir "$SMPROGRAMS\${APP_NAME}"
  DeleteRegKey HKLM "${UNINST_KEY}"
  DeleteRegKey HKLM "Software\Classes\Directory\shell\BytebackRecoveryVault"
  Goto uninstall_done

app_in_use:
  SetErrorLevel 1
  MessageBox MB_ICONSTOP "Byteback appears to be running. Please close Byteback and run uninstall again." /SD IDOK
  Abort

uninstall_incomplete:
  SetErrorLevel 1
  MessageBox MB_ICONSTOP "Some Byteback files could not be removed because they are in use. Close Byteback and try uninstalling again." /SD IDOK
  Abort

uninstall_done:
  ; User preferences (HKCU\Software\Byteback) and saved scan sessions
  ; (%LOCALAPPDATA%\Byteback\sessions) are intentionally preserved so
  ; upgrades and reinstalls do not discard user recovery state.
SectionEnd
