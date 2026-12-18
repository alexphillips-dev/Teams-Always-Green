' Teams Always Green.VBS
' Launches the main script hidden (no console window).

Option Explicit

Dim shell, scriptDir, scriptPath, ps, check, result, env
Set shell = CreateObject("WScript.Shell")

scriptDir = Left(WScript.ScriptFullName, InStrRev(WScript.ScriptFullName, "\") - 1)
scriptPath = scriptDir & "\app\runtime\Teams Always Green.ps1"

If Not CreateObject("Scripting.FileSystemObject").FileExists(scriptPath) Then
    MsgBox "Extract the entire ZIP before starting. Missing file:" & vbCrLf & scriptPath, vbCritical, "Teams Always Green"
    WScript.Quit 1
End If

' Pass the path as data so folder names cannot change the PowerShell command.
Set env = shell.Environment("Process")
' Let Windows PowerShell rebuild its module path if launched from PowerShell 7.
env.Remove "PSModulePath"
env("TAG_RUNTIME") = scriptPath
ps = """%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"" -NoProfile -NonInteractive -WindowStyle Hidden"
check = "$ErrorActionPreference = 'Stop'; $p = $env:TAG_RUNTIME; " & _
    "if ((Get-ExecutionPolicy) -in 'Restricted','AllSigned') { exit 20 }; " & _
    "if (Get-Item -LiteralPath $p -Stream Zone.Identifier -ErrorAction SilentlyContinue) { " & _
    "if ((Get-Content -LiteralPath $p -Stream Zone.Identifier) -match '^\s*ZoneId\s*=\s*[34]\s*$') { " & _
    "if ((Get-AuthenticodeSignature -LiteralPath $p).Status -eq 'NotSigned') { exit 21 } } }; exit 0"

result = shell.Run(ps & " -Command """ & check & """", 0, True)
If result = 20 Then
    MsgBox "PowerShell policy restricts this script. Contact your administrator about an approved version.", vbExclamation, "Teams Always Green"
    WScript.Quit 1
ElseIf result = 21 Then
    If MsgBox("Windows marked this unsigned script as downloaded from the internet:" & vbCrLf & _
        scriptPath & vbCrLf & vbCrLf & "Only continue if you have reviewed the script and trust its source." & _
        vbCrLf & "Unblock this file and run it?", vbYesNo + vbExclamation + vbDefaultButton2, "Teams Always Green") <> vbYes Then
        WScript.Quit 0
    End If
    result = shell.Run(ps & " -Command ""Unblock-File -LiteralPath $env:TAG_RUNTIME -ErrorAction Stop""", 0, True)
End If

If result <> 0 Then
    MsgBox "PowerShell could not check or unblock the script. Check file permissions or contact your administrator." & vbCrLf & scriptPath, vbCritical, "Teams Always Green"
    WScript.Quit 1
End If

shell.Run ps & " -File """ & scriptPath & """", 0, False

