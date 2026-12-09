#!/usr/bin/env python3
"""Comprobacion rapida e independiente del corpus AOT generado (--auto).

No usa el informe del emisor: lee los .cpp y comprueba
  * que cada parte tiene al menos una unidad y un register_generated_unit,
  * que el simbolo psp_func_<addr>/psp_body_<addr> concuerda con la direccion,
  * que cada unidad tiene una entrada register_function para su direccion,
  * que cada etiqueta L_ de una unidad es unica en todo el corpus,
  * que el numero de L_ == numero de register_function por parte,
  * que los ids de unidad son unicos entre partes,
  * que existe generated_units.csv y coincide con las unidades.
Si existe auto_codegen_report.json valida ademas cobertura exacta, semillas y
el numero de partes.

Uso: check_corpus.py DIR [DIR...]
"""
import glob
import json
import os
import re
import sys

RE_UNIT = re.compile(
    r"runtime\.register_generated_unit\((\d+)u, (0x[0-9A-F]{8})u, (\d+)u, "
    r"&(psp_func_[A-Za-z0-9_]+), &(psp_body_[A-Za-z0-9_]+)\);")
RE_REG = re.compile(
    r"runtime\.register_function\((0x[0-9A-F]{8})u, &(psp_func_[A-Za-z0-9_]+),")
RE_LABEL = re.compile(r"^L_([0-9A-F]{8}):", re.M)

# Compatibilidad con el corpus anterior (una unidad por fichero).
RE_UNIT_OLD = re.compile(
    r"register_generated_unit\((\d+)u, (0x[0-9A-F]{8})u, (\d+)u, "
    r"&(recomp_unit_\d+), &(recomp_unit_\d+)_entry\);")
RE_REG_OLD = re.compile(r"runtime\.register_function\((0x[0-9A-F]{8})u, &recomp_unit_\d+,")


def check(directory):
    parts = sorted(glob.glob(os.path.join(directory, "generated_part_*.cpp")))
    old_units = sorted(glob.glob(os.path.join(directory, "generated_unit_*.cpp")))
    if parts:
        files = parts
        unit_re, reg_re = RE_UNIT, RE_REG
        mode = "partes"
    elif old_units:
        files = old_units
        unit_re, reg_re = RE_UNIT_OLD, RE_REG_OLD
        mode = "unidad-por-fichero"
    else:
        sys.exit("sin generated_part_*.cpp ni generated_unit_*.cpp en %s" % directory)

    overlay = os.path.exists(os.path.join(directory, "overlay.json"))
    seen_labels = {}
    seen_ids = {}
    problems = []
    labels_total = 0
    regs_total = 0
    units_total = 0
    max_span = 0
    sizes = []
    for path in files:
        name = os.path.basename(path)
        sizes.append(os.path.getsize(path))
        text = open(path, encoding="utf-8").read()
        units = unit_re.findall(text)
        if not units and not overlay:
            problems.append("%s: sin register_generated_unit" % name)
            continue
        regs = reg_re.findall(text)
        if not regs:
            problems.append("%s: sin register_function" % name)
        # En las partes el numero de registros debe igualar el de etiquetas de
        # todo el fichero; en el modo antiguo, al menos cubrir sus unidades.
        labels = RE_LABEL.findall(text)
        if len(labels) != len(regs):
            problems.append("%s: %d etiquetas vs %d registros"
                            % (name, len(labels), len(regs)))
        for label in labels:
            if label in seen_labels:
                problems.append("etiqueta %s en %s y %s"
                                % (label, seen_labels[label], name))
            seen_labels[label] = name
        reg_by_address = {}
        for address, symbol in regs:
            reg_by_address.setdefault(address, set()).add(symbol)
        if not overlay:
            for unit_id, address, span, function, entry in units:
                units_total += 1
                address_hex = "%08X" % int(address, 16)
                if not function.endswith(address_hex):
                    problems.append("%s: %s no acaba en %s" % (name, function, address_hex))
                if not entry.endswith(address_hex):
                    problems.append("%s: %s no acaba en %s" % (name, entry, address_hex))
                if unit_id in seen_ids and seen_ids[unit_id] != name:
                    problems.append("id de unidad %s repetido en %s y %s"
                                    % (unit_id, seen_ids[unit_id], name))
                seen_ids[unit_id] = name
                if function not in reg_by_address.get(address, set()):
                    problems.append("%s: unidad %s sin register_function propio"
                                    % (name, function))
                max_span = max(max_span, int(span))
        labels_total += len(labels)
        regs_total += len(regs)

    # Manifiesto de unidades: una fila por unidad generada.
    csv_path = os.path.join(directory, "generated_units.csv")
    if os.path.exists(csv_path) and not overlay:
        rows = sum(1 for line in open(csv_path, encoding="utf-8") if line.strip())
        if rows - 1 != units_total:
            problems.append("generated_units.csv: %d filas vs %d unidades"
                            % (rows - 1, units_total))
    elif mode == "partes" and not overlay:
        problems.append("falta generated_units.csv")

    report_path = os.path.join(directory, "auto_codegen_report.json")
    if os.path.exists(report_path):
        report = json.load(open(report_path, encoding="utf-8"))
        if not report.get("coverage_exact", False):
            problems.append("informe: coverage_exact=false")
        if report.get("seeds_not_unit_start", 0) != 0:
            problems.append("informe: %d semillas no abren unidad"
                            % report.get("seeds_not_unit_start"))
        if not overlay and report.get("translation_units") != units_total:
            problems.append("informe: translation_units=%s vs %d reales"
                            % (report.get("translation_units"), units_total))
        if mode == "partes" and report.get("parts") != len(files):
            problems.append("informe: parts=%s vs %d ficheros"
                            % (report.get("parts"), len(files)))
        listed = report.get("part_manifest", [])
        if mode == "partes" and len(listed) != len(files):
            problems.append("informe: part_manifest con %d entradas" % len(listed))
        for item in listed:
            if not os.path.exists(os.path.join(directory, item.get("file", ""))):
                problems.append("informe: falta %s" % item.get("file"))

    if overlay:
        # En overlays el corpus conserva solo register_function por (overlay_id,
        # pc); el registro denso de paginas se elimina a proposito. La lista de
        # unidades y su parte/fichero sale de generated_units.csv.
        if not os.path.exists(csv_path):
            problems.append("overlay sin generated_units.csv")
        else:
            text_by_file = {}
            for path in files:
                text_by_file[os.path.basename(path)] = open(
                    path, encoding="utf-8").read()
            rows = list(open(csv_path, encoding="utf-8"))[1:]
            units_total = 0
            for row in rows:
                if not row.strip():
                    continue
                units_total += 1
                address, span, part, unit_id, file_name, function = (
                    row.strip().split(","))
                if file_name not in text_by_file:
                    problems.append("overlay: %s referencia %s inexistente"
                                    % (address, file_name))
                    continue
                text = text_by_file[file_name]
                entry = function.replace("psp_func_", "psp_body_", 1)
                if ("void %s(" % function) not in text:
                    problems.append("overlay: %s no define %s" % (file_name, function))
                if ("void %s(" % entry) not in text:
                    problems.append("overlay: %s no define %s" % (file_name, entry))
                if ("runtime.register_function(%su, &%s," % (address, function)) not in text:
                    problems.append("overlay: %s no registra %s" % (file_name, address))
                key = int(address, 16)
                if key in seen_ids:
                    problems.append("overlay: direccion %s repetida" % address)
                seen_ids[key] = file_name
                max_span = max(max_span, int(span))
            if report_path and os.path.exists(report_path):
                report = json.load(open(report_path, encoding="utf-8"))
                if report.get("translation_units") != units_total:
                    problems.append("overlay: translation_units=%s vs %d csv"
                                    % (report.get("translation_units"), units_total))

    if sizes:
        print("%s%s: ficheros=%d unidades=%d etiquetas=%d registros=%d unicas=%d "
              "span_max=%d bytes_min=%d bytes_max=%d"
              % (mode, " (overlay)" if overlay else "", len(files), units_total,
                 labels_total, regs_total, len(seen_labels), max_span,
                 min(sizes), max(sizes)))
    for problem in problems[:20]:
        print("  PROBLEMA:", problem)
    if len(problems) > 20:
        print("  ... %d problemas mas" % (len(problems) - 20))
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        sys.exit(__doc__)
    status = 0
    for argument in sys.argv[1:]:
        status |= check(argument)
    sys.exit(status)
