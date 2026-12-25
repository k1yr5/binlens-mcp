// YARA-lite rules for binlens-mcp: `binlens scan <file> --rules examples/rules/beacon.yar`
// or pass the text to the MCP tool `scan_yara_lite`.

rule Embedded_URL {
  meta:
    author = "binlens-mcp"
    description = "Finds HTTP(S)/FTP URLs in ASCII or wide strings"
  strings:
    $url = /(?:https?|ftp):\/\/[A-Za-z0-9._~:\/?#\[\]@!$&'()*+,;=%-]{4,}/
    $wide_scheme = "https://" wide ascii
  condition:
    any of them
}

rule Packer_Telltale {
  meta:
    description = "Common UPX markers; entropy_map gives a second opinion"
  strings:
    $upx0 = "UPX0" ascii
    $upx1 = "UPX1" ascii
    $upx_bang = "UPX!" ascii
  condition:
    any of them
}

rule Pe_Console_Fixture {
  meta:
    description = "Matches the generated fixture_pe64.exe / fixture_pe32.exe"
  strings:
    $exit = "ExitProcess" ascii
    $kernel32 = "KERNEL32.dll" nocase ascii
  condition:
    all of them
}
