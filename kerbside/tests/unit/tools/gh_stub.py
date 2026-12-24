def answer_lookup(existing):
    """Shell for a gh stub's `issue list`: EXISTING, under the title asked for.

    The scripts compare titles themselves, so the stub has to answer with
    the number and the title. It takes the title from the search it was
    given, which is what a real match would carry.
    """
    if not existing:
        return ':'
    return ('for arg in "$@"; do case "${arg}" in in:title*) '
            'title="${arg#in:title ?}"; '
            'printf \'%%s\\t%%s\\n\' \'%s\' "${title%%?}";; esac; done' % existing)
