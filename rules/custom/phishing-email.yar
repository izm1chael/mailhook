/*
    MailHook starter rules - phishing email heuristics.

    These rules are intentionally conservative heuristics, not a replacement
    for ClamAV, URL feeds or the other MailHook scanners. Tune thresholds and
    add site-specific rules under this directory.

    License: MIT (same as MailHook).
*/

rule Phishing_HTML_Credential_Form
{
    meta:
        author = "MailHook"
        description = "HTML email has a password field in a form that posts to a remote URL"
        severity = "high"
        license = "MIT"

    strings:
        $html    = "<html" ascii wide nocase
        $doctype = "<!doctype html" ascii wide nocase
        $form    = /<form[^>]+action\s*=\s*["']?https?:\/\// ascii nocase
        $pass    = /type\s*=\s*["']?password/ ascii nocase

    condition:
        ($html or $doctype) and $form and $pass
}

rule Phishing_HTML_Login_Form
{
    meta:
        author = "MailHook"
        description = "HTML email mimics a login form with user, password and hidden fields"
        severity = "medium"
        license = "MIT"

    strings:
        $doctype = "<!doctype html" ascii wide nocase
        $form    = /<form[^>]+action\s*=\s*["']?https?:\/\// ascii nocase
        $user    = /type\s*=\s*["']?(text|email|tel)/ ascii nocase
        $pass    = /type\s*=\s*["']?password/ ascii nocase
        $hidden  = /type\s*=\s*["']?hidden/ ascii nocase

    condition:
        $doctype and $form and $user and $pass and $hidden
}
