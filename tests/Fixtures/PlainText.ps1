# Copyright (c) 2026 Kainor LLC. Source-available, see LICENSE.md.
# What a child process printed, as text a failure message can carry. Dot-sourced in a BeforeAll by every test file that
# captures a child's output and puts it in an assertion, a -Because or a throw.
#
# A child pwsh prints its errors with ANSI colour, and Pester's NUnit export on Windows stopped at the escape character
# (0x1B) in a failure message and left test-results.xml cut short (2026-12-03). So escape sequences come out (CSI such
# as colour, OSC such as a hyperlink, and the two-character ones), then everything else XML 1.0 cannot hold: any other
# control character but tab and line breaks, U+FFFE and U+FFFF, and half of a surrogate pair standing alone. A whole
# pair (an emoji) stays. The rest of the text is unchanged, so an assertion reads what it read before.
#
# Each item of a pipeline comes out as one string, an error record (a line a native child wrote to stderr, under 2>&1)
# by its message; a single string, from Out-String or -join, stays one.
# tests/ChildOutput.Tests.ps1 tests this and finds a capture that does not go through it.
function ConvertTo-PlainText {
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Position = 0, ValueFromPipeline)] [AllowNull()] [object] $InputObject)
    process {
        $text = [string]$InputObject
        if (-not $text) { return $text }
        $noEscapes = [regex]::Replace($text, '\x1B(?:\[[0-?]*[ -/]*[@-~]|[ -/]+[0-~]|\][^\x07\x1B]*(?:\x07|\x1B\\)|[@-Z\\-_])', '')
        [regex]::Replace($noEscapes, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\uFFFE\uFFFF]|[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]', '')
    }
}
