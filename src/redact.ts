export const REDACTED = "[redacted]";

const NAME_CHAR = "[A-Za-z0-9_.-]";
const SECRET_WORD = String.raw`pass(?:wd|word|phrase)|secret|token|api[_-]?key|access[_-]?key|(?<![a-z])auth(?:orization)?(?![a-z])`;
const SECRET_NAME = `(?<!${NAME_CHAR})${NAME_CHAR}{0,64}(?:${SECRET_WORD})${NAME_CHAR}{0,64}`;
const AUTH_SCHEME = "(?:Bearer|Basic|Digest|Token)[ \\t]+";
const QUOTED_REDACTED = `["']${REDACTED.replace(/[[\]]/g, "\\$&")}["']`;

const PEM_PRIVATE_KEY = /(-----BEGIN ([A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?)-----)[\s\S]*?(?:-----END \2-----|$)/g;
const URL_PASSWORD = /\b([a-z][a-z0-9+.-]{0,31}:\/\/[^\s:@/]*):[^\s@/]+@/gi;
const WELL_KNOWN_TOKEN =
  /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16})\b/g;
const BEARER_TOKEN = /\b(Bearer)[ \t]+[A-Za-z0-9._~+/=-]+/gi;
const NAMED_QUOTED_VALUE = new RegExp(String.raw`(${SECRET_NAME}["']?[ \t]*[:=]>?[ \t]*)(["'])(?:(?!\2)[^\\\n]|\\.)+\2`, "gi");
const NAMED_WORD_VALUE = new RegExp(String.raw`(${SECRET_NAME})=(?![\s"'])\S+`, "gi");
const NAMED_LINE_VALUE = new RegExp(
  String.raw`(${SECRET_NAME}["']?(?:[ \t]*:[ \t]+|[ \t]+=>?[ \t]*|=>?[ \t]+))(${AUTH_SCHEME})?(?!>|${QUOTED_REDACTED})\S[^\n]*`,
  "gi",
);

export function redactSecrets(text: string): string {
  return text
    .replace(PEM_PRIVATE_KEY, `$1\n${REDACTED}\n-----END $2-----`)
    .replace(URL_PASSWORD, `$1:${REDACTED}@`)
    .replace(WELL_KNOWN_TOKEN, REDACTED)
    .replace(BEARER_TOKEN, `$1 ${REDACTED}`)
    .replace(NAMED_QUOTED_VALUE, `$1$2${REDACTED}$2`)
    .replace(NAMED_WORD_VALUE, `$1=${REDACTED}`)
    .replace(NAMED_LINE_VALUE, (_match, name: string, scheme: string | undefined) => `${name}${scheme ?? ""}${REDACTED}`);
}
