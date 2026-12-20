Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
exePath = dir & "\dist\Kanso\Kanso.exe"
If fso.FileExists(exePath) Then
  shell.Run """" & exePath & """", 1, False
Else
  shell.Run "pythonw.exe """ & dir & "\Kanso.pyw""", 0, False
End If
