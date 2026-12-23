"""Work out what an interpreter's arguments make it run.

Only options listed here are understood. Anything else means the script cannot
be told apart from an option's value, so nothing is trusted.
"""

import re
from dataclasses import dataclass, field

INTERPRETER = re.compile(r"^(python[\d.]*|perl[\d.]*|ruby[\d.]*|node|nodejs|bash|sh|dash|zsh)$")


@dataclass
class Syntax:
    flags: str              # letters that take no value
    values: str = ""        # letters whose value is attached or the next argument
    loads: str = ""         # like values, and the value is more code to load
    attached: str = ""      # letters that keep the rest of the group as their value
    digits: str = ""        # letters that may be followed by a number
    inline: str = ""        # letters that mean "the code is on the command line"
    startup: str = ""       # letters that make it run startup files first
    long_flags: tuple = ()
    long_values: tuple = ()
    long_loads: tuple = ()
    long_inline: tuple = ()


SHELL = Syntax(flags="abefhkmnprtuvxBCDEHPT", values="oO", startup="il",
               long_flags=("--norc", "--noprofile", "--posix", "--restricted", "--verbose"),
               long_loads=("--rcfile", "--init-file"))
SYNTAX = {
    "python": Syntax(flags="bBdEhiIOPqRsSuvx", values="WX", inline="cm",
                     long_values=("--check-hash-based-pycs",)),
    "perl": Syntax(flags="acfnpsStTuUvwWX", loads="IMm", attached="DFix", digits="l0C",
                   inline="eE"),
    "ruby": Syntax(flags="acdhlnpsSUvwy", values="EK", loads="Ir", attached="Fi", digits="0TW", inline="e"),
    "node": Syntax(flags="ci", values="C", loads="r", inline="ep",
                   long_flags=("--no-warnings", "--no-deprecation", "--trace-warnings",
                               "--enable-source-maps", "--expose-gc", "--preserve-symlinks"),
                   long_values=("--title", "--conditions"),
                   long_loads=("--require", "--import", "--loader", "--experimental-loader"),
                   long_inline=("--eval", "--print")),
}


@dataclass
class Run:
    script: str = ""        # the script argument, "" if there is none or it is not certain
    command: str = ""       # a shell's -c string
    loads: list = field(default_factory=list)   # other files it is told to load
    extra: bool = False     # runs code besides the script
    sure: bool = True       # every option was understood


def family(name):
    if name in ("bash", "sh", "dash", "zsh"):
        return "shell"
    for start in ("python", "perl", "ruby", "node"):
        if name.startswith(start):
            return start
    return ""


def parse(name, args):
    """What the interpreter called `name` runs when given `args`."""
    kind = family(name)
    syntax = SHELL if kind == "shell" else SYNTAX[kind]
    run = Run()
    command_mode = False
    rest = list(args)
    while rest:
        arg = rest[0]
        option = arg.startswith("-") or (kind == "shell" and arg.startswith("+"))
        if not option or arg == "-" and kind != "shell":
            break
        rest.pop(0)
        if arg == "--" or arg == "-":
            break
        if arg.startswith("--"):
            word, equals, value = arg.partition("=")
            if word in syntax.long_inline:
                return run
            if word in syntax.long_values + syntax.long_loads:
                if not equals:
                    value = rest.pop(0) if rest else ""
                if word in syntax.long_loads:
                    run.loads.append(value)
                    run.extra = True
            elif word not in syntax.long_flags:
                run.sure = False
            continue
        group = arg[1:]
        while group:
            letter, group = group[0], group[1:]
            if kind == "shell" and letter == "c":
                command_mode = True
            elif kind == "shell" and letter == "s":
                return run                              # the script comes from standard input
            elif letter in syntax.inline:
                return run
            elif letter in syntax.startup:
                run.extra = True
            elif letter in syntax.flags:
                continue
            elif letter in syntax.digits:
                group = group.lstrip("0123456789")
            elif letter in syntax.attached:
                break
            elif letter in syntax.values + syntax.loads:
                if kind == "shell":                     # -eo pipefail: the next argument
                    value = rest.pop(0) if rest else ""
                else:
                    value, group = group, ""
                    if not value:
                        value = rest.pop(0) if rest else ""
                if letter in syntax.loads:
                    run.loads.append(value)
                    run.extra = True
            else:
                run.sure = False
                break
    if rest and rest[0] != "-" and run.sure:
        if command_mode:
            run.command = rest[0]
        else:
            run.script = rest[0]
    return run
