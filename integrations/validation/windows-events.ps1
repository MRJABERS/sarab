# Makes 15 harmless test events for Sarab's rules on a Windows test computer. All end at once.
# "cmd /c rem ..." does nothing with the text after rem. The other programs are copies of Windows' own hostname.exe with
# deceptive names, in a new folder that is deleted at the end.
# Tell your team first: these are meant to look like an attack, so your protection may raise alarms or block them.
$ErrorActionPreference = "Stop"
$commands = @(
    "SARAB-TEST-01 sar%D9%A5b",
    "SARAB-TEST-02 nc -p %D9%A4%D9%A4%D9%A4%D9%A4",
    "SARAB-TEST-03 sar%D9%80ab",
    "SARAB-TEST-09 sar%E2%80%8Cab",
    "SARAB-TEST-10 powershell %E2%80%93NoLogo",
    "SARAB-TEST-11 s%D0%B0rab",
    "SARAB-TEST-12 robocopy %D8%A7%D9%84%D9%85%D8%B5%D8%AF%D8%B1 %D8%A7%D9%84%D9%87%D8%AF%D9%81 /MIR",
    "SARAB-TEST-14 http://%EF%BC%91%EF%BC%90.example/",
    "SARAB-TEST-91 %D8%AA%D9%82%D8%B1%D9%8A%D8%B1 %D8%A7%D9%84%D9%85%D8%A8%D9%8A%D8%B9%D8%A7%D8%AA %D9%A2%D9%A0%D9%A2%D9%A6.docx",
    "SARAB-TEST-92 %D9%86%D9%85%DB%8C%E2%80%8C%D8%AE%D9%88%D8%A7%D9%87%D9%85",
    "SARAB-TEST-93 copy %D8%A7%D9%84%D9%85%D8%B5%D8%AF%D8%B1 %D8%A7%D9%84%D9%87%D8%AF%D9%81",
    "SARAB-TEST-94 caf%C3%A9 10%C2%A0%E2%82%AC %E2%80%93 na%C3%AFve"
)
$programs = @(
    "SARAB-TEST-04_invoice.pdf%E3%85%A4%E3%85%A4%E3%85%A4.exe",
    "SARAB-TEST-07_invoice%E2%80%AEfdp.exe",
    "SARAB-TEST-95_%D8%AA%D9%82%D8%B1%D9%8A%D8%B1.exe"
)
foreach ($coded in $commands) {
    $text = [uri]::UnescapeDataString($coded)
    Start-Process "$env:SystemRoot\System32\cmd.exe" -ArgumentList "/d /c rem $text" -WindowStyle Hidden -Wait
}
$folder = Join-Path ([IO.Path]::GetTempPath()) ("sarab-test-" + [guid]::NewGuid())
New-Item -ItemType Directory $folder | Out-Null
try {
    foreach ($coded in $programs) {
        $file = Join-Path $folder ([uri]::UnescapeDataString($coded))
        Copy-Item -LiteralPath "$env:SystemRoot\System32\hostname.exe" -Destination $file
        Start-Process -FilePath $file -WindowStyle Hidden -Wait
    }
} finally {
    Remove-Item -LiteralPath $folder -Recurse -Force
}
Write-Output "Done: 15 test events. Wait until your SIEM has them."
