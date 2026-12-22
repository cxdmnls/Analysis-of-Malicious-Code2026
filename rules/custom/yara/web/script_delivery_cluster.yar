rule Custom_Web_Script_Download_And_Obfuscation {
    meta:
        description = "Web script combines obfuscation with remote retrieval or navigation"
        confidence = "medium"
    strings:
        $eval = "eval(" ascii nocase
        $fromchar = "fromCharCode" ascii nocase
        $atob = "atob(" ascii nocase
        $b64 = "base64" ascii nocase
        $fetch = "fetch(" ascii nocase
        $xhr = "XMLHttpRequest" ascii nocase
        $location = "location.href" ascii nocase
        $iframe = "<iframe" ascii nocase
        $script = "<script" ascii nocase
    condition:
        filesize < 10MB and
        (2 of ($eval, $fromchar, $atob, $b64)) and
        (2 of ($fetch, $xhr, $location, $iframe)) and
        ($script or $eval or $fromchar)
}
