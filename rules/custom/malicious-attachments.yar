/*
    MailHook starter rules - dangerous email attachments.

    License: MIT (same as MailHook).
*/

rule Email_Executable_Attachment
{
    meta:
        author = "MailHook"
        description = "Email carries an executable or script attachment"
        severity = "high"
        license = "MIT"

    strings:
        $disp = "Content-Disposition: attachment" ascii wide nocase
        $name = /filename\s*=\s*"?[^"\r\n]+\.(exe|scr|pif|com|bat|cmd|js|jse|vbs|vbe|wsf|hta|ps1|msi|jar)"/ ascii nocase

    condition:
        $disp and $name
}

rule Email_Double_Extension_Attachment
{
    meta:
        author = "MailHook"
        description = "Attachment uses a double extension to disguise an executable"
        severity = "high"
        license = "MIT"

    strings:
        $disp = "Content-Disposition: attachment" ascii wide nocase
        $name = /filename\s*=\s*"?[^"\r\n]+\.(pdf|doc|docx|xls|xlsx|ppt|pptx|rtf|txt|jpg|jpeg|png|gif|zip)\.(exe|scr|js|vbs|bat|cmd|com|pif|hta|ps1)"/ ascii nocase

    condition:
        $disp and $name
}

rule Zip_Attachment_Contains_Executable
{
    meta:
        author = "MailHook"
        description = "ZIP attachment contains a Windows executable"
        severity = "medium"
        license = "MIT"

    strings:
        $zip = { 50 4B 03 04 }
        $exe = ".exe" ascii nocase
        $dll = ".dll" ascii nocase

    condition:
        $zip at 0 and any of ($exe, $dll)
}
