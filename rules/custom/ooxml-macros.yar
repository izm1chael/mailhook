/*
    MailHook starter rules - macro-laden documents.

    OOXML files (docx/xlsx/pptx) are ZIP containers; the VBA project path is
    stored uncompressed in the ZIP directory, so it can be matched directly.
    Legacy OLE documents (doc/xls) store the VBA project name in the OLE
    directory.

    License: MIT (same as MailHook).
*/

rule OOXML_Macro_Enabled
{
    meta:
        author = "MailHook"
        description = "OOXML document contains a VBA macro project"
        severity = "high"
        license = "MIT"

    strings:
        $zip   = { 50 4B 03 04 }
        $word  = "word/vbaProject.bin" ascii wide
        $excel = "xl/vbaProject.bin" ascii wide
        $ppt   = "ppt/vbaProject.bin" ascii wide

    condition:
        $zip at 0 and any of ($word, $excel, $ppt)
}

rule OLE_Macro_Document
{
    meta:
        author = "MailHook"
        description = "Legacy OLE document contains a VBA macro project"
        severity = "high"
        license = "MIT"

    strings:
        $ole   = { D0 CF 11 E0 A1 B1 1A E1 }
        $vba   = "_VBA_PROJECT" ascii wide
        $macro = "Macros" ascii wide

    condition:
        $ole at 0 and any of ($vba, $macro)
}
