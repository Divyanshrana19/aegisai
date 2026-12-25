# Session-only portable toolchain activation (leaves system PATH and registry untouched)
$ToolsRoot = "C:\Users\divya\tools"
if (Test-Path "$ToolsRoot\jdk-21\bin\java.exe") {
    $env:JAVA_HOME = "$ToolsRoot\jdk-21"
    $env:PATH = "$ToolsRoot\jdk-21\bin;$ToolsRoot\maven\bin;$ToolsRoot\node;$env:PATH"
} else {
    Write-Warning "Portable JDK 21 not found at $ToolsRoot\jdk-21"
}
