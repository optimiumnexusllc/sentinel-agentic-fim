import re, glob, json, sys
FR = re.compile(r"[A-Za-zÀ-ÿ]")
def clean(t):
    t = re.sub(r"\s+", " ", t).strip()
    return t
def good(t):
    if len(t) < 2 or not FR.search(t): return False
    if re.match(r"^[#.\[\]:\w-]+( [#.\[\]:\w=\"'-]+)*$", t) and " " not in t and not re.search(r"[à-ÿ]", t) and t[0].islower(): return False
    if re.search(r"(^|\s)(var\(|rgba\(|px;|=>|function|return |querySelector|\.forEach|innerHTML|data-[a-z]+=)", t): return False
    if t.startswith(("#", ".", "/api", "http", "/js", "/css", "M", "<")) and " " not in t: return False
    if re.fullmatch(r"[a-z_]+", t): return False   # identifiers
    return True
out = set()
for f in [x for x in sorted(glob.glob(sys.argv[1] + "/js/*.js")) if "/i18n" not in x] + [sys.argv[1] + "/index.html"]:
    s = open(f, encoding="utf-8").read()
    s = re.sub(r"I\('.*?'\)", "", s)          # icons
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    s = re.sub(r"(?m)^\s*//.*$", "", s)
    # template literals: static parts, split on interpolations and tags
    for m in re.finditer(r"`((?:[^`\\]|\\.)*)`", s, flags=re.S):
        body = re.sub(r"\$\{(?:[^{}]|\{[^{}]*\})*\}", "\x00", m.group(1))
        for part in re.split(r"<[^>]*>|\x00", body):
            t = clean(part)
            if good(t) and not re.search(r"[{}`;]", t): out.add(t)
        for a in re.finditer(r'(?:placeholder|title|aria-label|data-tip)="([^"$]+)"', body):
            t = clean(a.group(1))
            if good(t): out.add(t)
    for m in re.finditer(r'"((?:[^"\\\n]|\\.){2,300})"|\'((?:[^\'\\\n]|\\.){2,300})\'', s):
        t = clean(m.group(1) or m.group(2) or "")
        if good(t) and (" " in t or re.search(r"[À-ÿ]", t) or t[0].isupper()) and not re.search(r"[<>{}`;]|\$\{", t):
            out.add(t)
bad = re.compile(r"\$\(|esc\(|SAF\.|=>|===|\?\.|\.join|\.slice|&&|\|\||#\w|\[data|\+ | \+|localeCompare|toUpperCase|^&|^\)|^\(\||\bnew Date\b|\.pop\(|\.split\(|\bb\.|\bx\.|\be\.|\bc\)|prefers-color|^[a-z]+:|\bI\(|<|>|\\n|\\\"")
noise = re.compile(r"^([a-z0-9_-]{1,14})( [a-z0-9_-]{1,14}){0,4}$")
keep = []
for t in sorted(out):
    if bad.search(t) or not re.search(r"[A-Za-zÀ-ÿ]{2}", t): continue
    if noise.match(t) and not re.search(r"[à-ÿ]", t): continue
    if re.search(r"(grid-template|minmax|repeat\(|\d+px|^[,:] ?[a-z_]+:?$|^: |^, |^/[a-z])", t): continue
    if t.startswith(("X-SAF", "Content-Security", "openid ")): continue
    if not re.search(r"[a-zà-ÿ]{2}", t.lower()) or not re.search(r"[À-ÿ]|\b(le|la|les|de|des|du|un|une|et|ou|en|au|aux|par|pour|sur|avec|sans|est|sont|à)\b|^[A-ZÀ-Ý][a-zà-ÿ]+", t): continue
    keep.append(t)
json.dump(keep, sys.stdout, ensure_ascii=False, indent=0)
