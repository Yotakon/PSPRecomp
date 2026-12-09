#!/usr/bin/env python3
"""Comprobacion rapida e independiente del corpus AOT generado (--auto).

No usa el informe del emisor: lee los .cpp y comprueba
  * que cada unidad tiene id/nombre coherentes con su fichero,
  * que tiene al menos una etiqueta L_ y un register_function,
  * que cada etiqueta L_ de una unidad es unica en todo el corpus,
  * que el numero de L_ == numero de register_function por unidad,
  * que la unidad registra su span con register_generated_unit.
Uso: check_corpus.py DIR [DIR...]
"""
import glob
import os
import re
import sys

RE_UNIT = re.compile(r"register_generated_unit\((\d+)u, (0x[0-9A-F]{8})u, (\d+)u, &recomp_unit_(\d+), &recomp_unit_(\d+)_entry\);")
RE_LABEL = re.compile(r"^L_([0-9A-F]{8}):", re.M)
RE_REG = re.compile(r"runtime\.register_function\((0x[0-9A-F]{8})u, &recomp_unit_(\d+),")


def check(directory):
    files = sorted(glob.glob(os.path.join(directory, "generated_unit_*.cpp")))
    if not files:
        sys.exit("sin generated_unit_*.cpp en %s" % directory)
    seen = {}
    problems = []
    labels_total = 0
    regs_total = 0
    max_span = 0
    for path in files:
        name = os.path.basename(path)
        file_id = int(re.search(r"generated_unit_(\d+)\.cpp", name).group(1))
        text = open(path, encoding="utf-8").read()
        m = RE_UNIT.search(text)
        if m is None:
            problems.append("%s: sin register_generated_unit" % name)
            continue
        unit_id, address, span, sym_id, sym_entry_id = m.groups()
        if int(unit_id) != file_id or int(sym_id) != file_id or int(sym_entry_id) != file_id:
            problems.append("%s: id incoherente %s/%s/%s" % (name, unit_id, sym_id, sym_entry_id))
        max_span = max(max_span, int(span))
        labels = RE_LABEL.findall(text)
        regs = RE_REG.findall(text)
        if not labels:
            problems.append("%s: unidad sin etiquetas" % name)
        if not regs:
            problems.append("%s: unidad sin register_function" % name)
        if len(labels) != len(regs):
            problems.append("%s: %d etiquetas vs %d registros" % (name, len(labels), len(regs)))
        for label in labels:
            if label in seen:
                problems.append("etiqueta %s en %s y %s" % (label, seen[label], name))
            seen[label] = name
        labels_total += len(labels)
        regs_total += len(regs)
    print("unidades=%d etiquetas=%d registros=%d unicas=%d span_max=%d"
          % (len(files), labels_total, regs_total, len(seen), max_span))
    for problem in problems[:20]:
        print("  PROBLEMA:", problem)
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        sys.exit(__doc__)
    status = 0
    for argument in sys.argv[1:]:
        status |= check(argument)
    sys.exit(status)
