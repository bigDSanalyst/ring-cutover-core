"""Random expressions in the part of CEL that formal/RingCutover/Cel.lean defines, and random objects for them.

The weights matter: a fault in those definitions goes unnoticed if hardly any expression shows it. One run of
test_apiserver.py has 2400 expressions, and each of 75 planted faults showed in at least eight of them.
"""
import re

# The fields of the objects by the kind of value that they usually have. Each name is one letter.
FIELDS = {"object": "op", "objects": "lm", "strings": "wx", "string": "st", "int": "ij", "bool": "bc", "any": "nu"}
ANY = (None, None, None, True, 1, "a", ["a"], [1, "a", None], {}, {"a": None, "b": 1})
# Few letters, so that patterns often fit. Without regard to case, Go also takes the long s and the Kelvin sign for the
# letters s and k.
LETTERS, SIGNS = "aAkKsS_0@:", "ks\u017f\u212a\u212a\n\t\\"
DIGEST = "@sha256:" + 8 * "0123abcd"
WORDS = ("", "", "/", "\U0001f600", "CREATE", "SYS_ADMIN", "\u017fys_admin", "cap_all", f"x{DIGEST}", f"{DIGEST}0",
         f"{DIGEST}\n", DIGEST[:-1])
# Those of the guard.
PATTERNS = ("@sha256:[0-9a-f]{64}$", "[^A-Za-z_]", "(?i)^(CAP_)?(ALL|SYS_ADMIN|NET_ADMIN|SYS_PTRACE)$")


# ---------- Objects ----------

def random_string(rng):
    return rng.choice(WORDS) if rng.random() < 0.3 else "".join(rng.choices(rng.choice((LETTERS, SIGNS)), k=rng.randint(1, 3)))


def random_object(rng, depth=2, known=None):
    """Most of the fields, in any order. `known`: the values so far, some of which come again."""
    known = {} if known is None else known
    fields = [(name, kind) for kind, names in FIELDS.items() if depth or kind not in ("object", "objects") for name in names]
    return {name: random_value(rng, kind, depth, known) for name, kind in rng.sample(fields, len(fields) - rng.randrange(3))}


def random_value(rng, kind, depth, known):
    if rng.random() < 0.05:
        return rng.choice(ANY)
    values = known.setdefault((kind, depth) if kind in ("object", "objects") else kind, [])
    if values and rng.random() < 0.5:
        return similar(rng, rng.choice(values))
    if kind == "object":
        value = random_object(rng, max(depth - 1, 0), known)
    elif kind in ("objects", "strings"):
        value = [random_value(rng, kind[:-1], depth, known) for _ in range(rng.choice((0, 1, 2, 2, 3)))]
    elif kind == "string":
        value = random_string(rng)
    else:
        value = rng.choice({"int": (0, 1, -1, 80, 8080), "bool": (True, False), "any": ANY}[kind])
    values.append(value)
    return value


def similar(rng, value):
    """The same value, or nearly the same one."""
    if isinstance(value, dict):
        fields = rng.sample(list(value.items()), len(value))  # In another order.
        return dict(rng.choice((fields, fields, fields[1:], [*fields[1:], *((name, None) for name, _ in fields[:1])])))
    if not value or rng.random() < 0.5:
        return value
    if isinstance(value, bool):
        return 1
    return {str: str.swapcase, int: int.__neg__, list: lambda entries: entries[:-1]}[type(value)](value)


# ---------- Regular expressions ----------

def random_pattern(rng):
    if rng.random() < 0.15:
        return rng.choice(PATTERNS)
    ignore_case = rng.random() < 0.4
    pattern = alternatives(rng, 2, not ignore_case)
    return "(?i)" * ignore_case + rng.choice((pattern, f"^{pattern}", f"{pattern}$", *[f"^({pattern})$"] * 3))


def alternatives(rng, depth, classes):
    """`classes`: also some like [^a-k_]. The definitions do not have them together with (?i)."""
    def atom():
        what = rng.random()
        if what < 0.2 and depth:
            return f"({alternatives(rng, depth - 1, classes)})"
        if what < 0.5 and classes:
            entries = rng.choices(("a-k", "k-z", "A-K", "S-a", "0-9", *LETTERS[:-2]), k=rng.randint(1, 3))
            return f"[{rng.choice(('', '^'))}{''.join(entries)}]"
        return rng.choice("^$" if what > 0.95 else LETTERS if classes else LETTERS[:7])

    def sequence():
        return "".join(atom() + rng.choice(("", "", "", "?", "{1}", "{2}", "{3}")) for _ in range(rng.choice((0, 1, 1, 2, 3))))
    return "|".join(sequence() for _ in range(rng.choice((1, 1, 2, 3))))


# ---------- Expressions ----------

class Expressions:
    """The methods write a blank between any two tokens. `scope` has the variables of the loops around an expression and the
    kinds of their values. The depth bounds how far expressions stand in one another.

    The API server refuses an expression if it can tell that the kinds do not fit. So only fields may be of any kind. And no
    loop is over a value that may be an empty text: Kubernetes 1.34 says that this is an error, and 1.38 does not.
    """

    def __init__(self, rng):
        self.rng = rng

    def text(self):
        rng = self.rng
        if rng.random() < 0.3:
            text = self.matches("object . spec . s")
        else:
            text = self.condition({}, rng.choice((0, 0, 1, 2, 3)))
        # Only two words need a blank between them.
        return re.sub(r"(\b \b)| ", lambda blank: " " * rng.choice((1, 1, 2) if blank[1] else (0, 0, 1, 2)), text)

    # ---------- Values ----------

    def literal(self):
        while True:
            text = random_string(self.rng) if self.rng.random() < 0.8 else self.rng.choice("".join(FIELDS.values()))
            if not {"\\", "\n", "\t"} & set(text):
                return f"'{text}'"

    def field(self, kind, scope, depth):
        """A field that usually has a value of this kind."""
        of, name = self.value("object", scope, depth), self.rng.choice(FIELDS[kind])
        return f"{of} . {name}" if self.rng.random() < 0.8 else f"{of} [ '{name}' ]"

    def entry(self, kind, scope, depth):
        """An entry of a list, which may be too short for it."""
        number = self.rng.choice("0001") if self.rng.random() < 0.7 else self.field("int", scope, depth)
        return f"{self.value(kind + 's', scope, depth)} [ {number} ]"

    def choice(self, a, b, scope, depth):
        return f"( {self.condition(scope, depth, 1)} ? {a} : {b} )"

    def value(self, kind, scope, depth):
        rng, less = self.rng, max(depth - 1, 0)
        ways = [lambda name=name: name for name in scope if scope[name] == kind] * 3
        ways += {"object": [lambda: rng.choice(("object . spec", "object . spec", "object . spec", "oldObject . spec"))] * 3,
                 "strings": [lambda: f"[ {' , '.join(self.literal() for _ in range(rng.randint(1, 3)))} ]"] * 2,
                 "string": [*[self.literal] * 3, lambda: "request . operation"],
                 "int": [lambda: rng.choice(("0", "1", "80", "8080"))] * 3,
                 "bool": [lambda: rng.choice(("true", "false"))]}.get(kind, [])
        if kind != "object":
            ways += [lambda: self.field(kind, scope, less)] * 5
        if kind not in ("object", "objects", "strings"):  # A field whose name is the variable of a loop.
            ways += [lambda name=name: f"{self.value('object', scope, less)} [ {name} ]"
                     for name in scope if scope[name] == "string"] * 2
        if depth:
            if kind == "object":
                ways += [lambda: self.field(kind, scope, less)] * 3
            if kind + "s" in FIELDS:
                ways += [lambda: self.entry(kind, scope, less)] * 2
            names = [f"'{name}'" for name in FIELDS[kind]]
            ways += [lambda: self.choice(self.value(kind, scope, less), self.value(kind, scope, less), scope, less),
                     lambda: f"{self.value('object', scope, less)} [ {self.choice(*names, scope, less)} ]"]
        return rng.choice(ways)()

    # ---------- Conditions ----------

    def condition(self, scope, depth, loosest=0):
        """In parentheses if the operator binds more loosely than `loosest` says: 0 `? :`, 1 `||`, 2 `&&`, 3 `==`, `!=` and
        `in`, 4 `!`."""
        rng = self.rng

        def sub(level):
            return self.condition(scope, depth - 1, level)
        if depth and rng.random() < 0.8:
            level, text = rng.choice((
                lambda: (4, f"! {sub(4)}"),
                *[lambda: (4, self.loop(scope, depth - 1))] * 5,
                *[lambda: (2, f"{sub(2)} && {sub(2)}")] * 3,
                *[lambda: (1, f"{sub(1)} || {sub(1)}")] * 3,
                lambda: (0, f"{sub(1)} ? {sub(1)} : {sub(0)}")))()
        else:
            level, text = rng.choice((
                lambda: (4, self.has(scope, depth)),
                lambda: (4, self.matches(self.value("string", scope, depth))),
                lambda: (4, self.value("bool", scope, depth)),
                lambda: (4, rng.choice(("", "! ")) + self.field(rng.choice(("bool", "any")), scope, depth)),
                lambda: (3, self.type(scope, depth)),
                *[lambda: (3, self.relation(scope, depth))] * 5))()
        return f"( {text} )" if level < loosest or rng.random() < 0.08 else text

    def loop(self, scope, depth):
        kind, entry = self.rng.choice((("strings", "string"), *[("objects", "object")] * 2, ("object", "string")))
        name, of = self.rng.choice("vvvvvc"), self.value(kind, scope, depth + 1)
        if kind == "object" and self.rng.random() < 0.4:
            rule = f"{name} {self.rng.choice(('==', '!='))} '{self.rng.choice(FIELDS['any'])}'"
        else:
            rule = self.condition(scope | {name: entry}, depth)
        return f"{of} . {self.rng.choice(('all', 'exists'))} ( {name} , {rule} )"

    def matches(self, text):
        return f"{text} . matches ( '{random_pattern(self.rng)}' )"

    def has(self, scope, depth):
        of = self.value("object", scope, depth) if self.rng.random() < 0.7 else (
            self.field(self.rng.choice(list(FIELDS)), scope, depth))
        return f"has ( {of} . {self.rng.choice(''.join(FIELDS.values()))} )"

    def type(self, scope, depth):
        kind = self.rng.choice(("any", "strings", "objects"))
        return f"type ( {(self.value if kind == 'any' else self.field)(kind, scope, depth)} ) != list"

    def relation(self, scope, depth):
        rng, sign, less = self.rng, self.rng.choice(("==", "!=", "in", "in")), max(depth - 1, 0)
        kind = rng.choice(("string", "string", "any", "any", "bool", "bool", *FIELDS))
        if sign != "in" and rng.random() < 0.4:
            of, (a, b) = self.value("object", scope, less), rng.sample(FIELDS[kind], 2)
            return f"{of} . {a} {sign} {of} . {b}"
        if kind == "bool":  # Relations in a row are read from the left.
            left = rng.choice((
                self.relation, self.relation, lambda *args: self.condition(*args, 3),
                lambda *args: f"! {self.field(rng.choice(('bool', 'any')), *args)}"))(scope, less)
        elif kind + "s" in FIELDS and rng.random() < 0.2:
            left = self.entry(kind, scope, less)
        else:
            left = (self.value if kind == "string" or sign != "in" else self.field)(kind, scope, depth)
        if sign != "in":
            right = self.condition(scope, less, 4) if kind == "bool" else self.value(kind, scope, depth)
        else:
            where = rng.choice(("strings", "objects", "object", "any"))
            if kind + "s" in FIELDS and rng.random() < 0.6:
                where = kind + "s"
            right = (self.value if kind == "string" else self.field)(where, scope, depth)
        return f"{left} {sign} {right}"
