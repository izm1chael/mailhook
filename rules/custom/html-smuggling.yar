/*
    MailHook starter rules - HTML smuggling.

    HTML smuggling hides a payload inside an HTML attachment and builds the
    downloaded file in the browser with JavaScript (base64 blobs, Blob/
    Uint8Array, shellcode arrays). These rules look for that combination rather
    than for a single suspicious string.

    License: MIT (same as MailHook).
*/

rule HTML_Smuggling_Base64_Executable
{
    meta:
        author = "MailHook"
        description = "HTML decodes a base64 executable/octet-stream payload with atob()"
        severity = "high"
        license = "MIT"

    strings:
        $html   = "<html" ascii wide nocase
        $mime   = /data:application\/(octet-stream|x-msdownload|vnd\.microsoft\.portable-executable);base64,/ ascii nocase
        $decode = /atob\s*\(/ ascii

    condition:
        $html and $mime and $decode
}

rule HTML_Smuggling_Blob_Download
{
    meta:
        author = "MailHook"
        description = "HTML builds a Blob from a Uint8Array and triggers a download"
        severity = "high"
        license = "MIT"

    strings:
        $html   = "<html" ascii wide nocase
        $blob   = /new\s+Blob\s*\(/ ascii
        $array  = /new\s+Uint8Array\s*\(/ ascii
        $anchor = /\.(download|href)\s*=/ ascii
        $click  = /\.click\s*\(\s*\)/ ascii

    condition:
        $html and $blob and $array and $anchor and $click
}

rule HTML_Smuggling_Shellcode_Array
{
    meta:
        author = "MailHook"
        description = "HTML contains a byte array plus dynamic code execution"
        severity = "high"
        license = "MIT"

    strings:
        $html  = "<html" ascii wide nocase
        $bytes = /0x[0-9a-fA-F]{2}\s*,\s*0x[0-9a-fA-F]{2}\s*,\s*0x[0-9a-fA-F]{2}\s*,\s*0x[0-9a-fA-F]{2}/ ascii
        $exec  = /new\s+Function|eval\s*\(|execScript/ ascii

    condition:
        $html and $bytes and $exec
}
