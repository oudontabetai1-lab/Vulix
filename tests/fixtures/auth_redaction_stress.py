"""再現可能な認証秘匿化の長大入力24形。すべて合成データ。"""


def auth_redaction_stress_cases(size: int) -> dict[str, str]:
    def fill(prefix, unit, suffix=""):
        count, remainder = divmod(max(0, size - len(prefix) - len(suffix)), len(unit))
        return prefix + unit * count + unit[:remainder] + suffix

    return {
        "key_spaces": fill("Authorization", " ", ": }"),
        "separator_newlines": fill("a:", "\n", "}"),
        "bearer_newlines": fill("Authorization: Bearer ", "\n", "}"),
        "unbroken_key": fill("", "x", "%3B"),
        "auth_commas": fill("Authorization: Basic ", "tok,", "end"),
        "nonsecret_commas": fill("Accept: ", "text/html,", "end"),
        "adjacent_headers": fill("", "X-Forwarded-For: a, b X-Api-Key: lab, "),
        "sensitive_headers": fill("", "Authorization: Basic lab, X-Api-Key: lab, "),
        "percent20_failure": fill("Authorization", "%20", "%3B"),
        "percent20_headers": fill("", "Authorization%3A%20Basic%20lab "),
        "encoded_pluses": fill("Authorization", "+", "%3A+lab"),
        "a_plus_failure": fill("", "a+", "%3B"),
        "digest_repeated": fill("", "Digest a=lab "),
        "digest_parameters": fill("Digest ", 'username="lab", ', 'response="tail"'),
        "digest_escaped_parameters": fill("Digest ", r'username=\"lab\", ', r'response=\"tail\"'),
        "digest_unclosed_quote": fill('Digest username="', "a"),
        "digest_unclosed_escapes": fill('Digest username="', r'\"', "\n"),
        "digest_header_tail": fill('Authorization: Digest username="', "a", '", nonce="lab"'),
        "sigv4_repeated": fill("AWS4-HMAC-SHA256 ", "Credential=lab/s3, ", "Signature=lab"),
        "sigv4_spaces": fill("AWS4-HMAC-SHA256 Credential=", " ", "}"),
        "sigv4_long_value": fill("AWS4-HMAC-SHA256 Credential=", "a", ","),
        "sigv4_fields": fill("", "SignedHeaders=host;x-date, Signature=lab, "),
        "quoted_headers": fill("", '"Authorization": "Basic lab", "X-Api-Key": "lab", '),
        "existing_markers": fill("Authorization: Basic ", "<redacted>, ", "lab"),
    }
