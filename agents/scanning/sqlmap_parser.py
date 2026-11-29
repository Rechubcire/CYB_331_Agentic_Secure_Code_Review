import re


def parse_sqlmap_output(stdout, stderr="", return_code=0):
    """Parse real sqlmap output into the Section 9.2 summary shape:
    {injectable, dbms, tables_count, outcome}.

    injectable: one {parameter, place, techniques} entry per distinct
    "Parameter: <name> (<place>)" block sqlmap printed, techniques
    being every "Type: ..." line under that block.
    dbms: the "back-end DBMS: ..." line if sqlmap identified one, else
    None.
    tables_count: number of "Table: <name>" lines sqlmap printed under
    the 'schema' preset's dump, else None. NOTE: unverified against a
    real schema-preset run this session (only confirm/deep were
    exercised live) -- treat this field with the same caution as any
    other untested branch until it's checked against real output.
    outcome: "finding" if injectable is non-empty, else "none".

    Process failures (timeout, nonzero exit) are not this function's
    concern -- per controller/execute's own TRY/ON timeout/ON exception
    handling (Section 5), the wrapper raises and the caller catches it.
    This function raises RuntimeError on a nonzero return_code rather
    than inventing a status field.
    """
    if return_code != 0:
        raise RuntimeError(f"sqlmap exited {return_code}: {stderr[:500]}")

    database = re.search(r"back-end DBMS:\s*([^\r\n]+)", stdout, re.IGNORECASE)
    dbms = database.group(1).strip() if database else None

    parameters = list(re.finditer(
        r"Parameter:\s*(.+?)\s*\((.+)\)\s*$", stdout, re.MULTILINE,
    ))

    injectable = []
    for index, parameter in enumerate(parameters):
        start = parameter.end()
        end = (
            parameters[index + 1].start()
            if index + 1 < len(parameters)
            else len(stdout)
        )
        section = stdout[start:end]
        techniques = [t.strip() for t in re.findall(r"Type:\s*([^\r\n]+)", section)]
        injectable.append({
            "parameter": parameter.group(1),
            "place": parameter.group(2),
            "techniques": techniques,
        })

    tables = re.findall(r"^Table:\s*(\S+)", stdout, re.MULTILINE)
    tables_count = len(tables) if tables else None

    return {
        "injectable": injectable,
        "dbms": dbms,
        "tables_count": tables_count,
        "outcome": "finding" if injectable else "none",
    }
