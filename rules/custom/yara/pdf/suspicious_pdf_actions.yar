rule Custom_PDF_Active_Content_Cluster {
    meta:
        description = "PDF active content paired with an automatic action or embedded payload"
        confidence = "medium"
    strings:
        $pdf = "%PDF-" ascii
        $js1 = "/JavaScript" ascii nocase
        $js2 = "/JS " ascii nocase
        $open = "/OpenAction" ascii nocase
        $aa = "/AA" ascii
        $launch = "/Launch" ascii nocase
        $embed = "/EmbeddedFile" ascii nocase
        $filter = "/Filter /FlateDecode" ascii
    condition:
        $pdf in (0..1024) and
        (($js1 or $js2) and ($open or $aa) or ($launch and $embed) or (2 of ($js*, $open, $aa, $launch, $embed) and $filter))
}
