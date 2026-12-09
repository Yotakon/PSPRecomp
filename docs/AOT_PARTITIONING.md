# Particion AOT por semillas, agrupada en partes

`psp_recomp --auto` mantiene la particion lineal **por semillas de funcion**
(una unidad = una funcion guest) pero ya no emite un `.cpp` por unidad. Cada
unidad sigue siendo una funcion C++ propia con simbolo por direccion
(`psp_func_<addr>` / `psp_body_<addr>`) y muchas unidades comparten un fichero
(parte). Es el modelo del port de referencia: funciones C pequenas, pocos
ficheros grandes.

```
unidad i  =  instrucciones cubiertas en [seed_i, seed_{i+1})
address_i =  seed_i
span_i    =  ultimo byte de codigo cubierto de la unidad - address_i
```

`seed` son las entradas de `psprecomp::analyze_program_linear`
(`program.seeds`: entry del modulo, destinos de `jal`, prologos detectados y las
semillas extra del CSV) y las entradas de bloque que el analisis descubre
(`covered_entry_labels`). Como el analisis recorre el programa entero desde esas
raices, `[seed_i, seed_{i+1})` es una frontera valida: cada semilla abre funcion,
ninguna instruccion cubierta cae en dos unidades y la union de unidades es
exactamente `covered_labels`. El informe emite `covered_seeds` y
`seeds_not_unit_start` (debe ser 0).

Si un rango ejecutable tiene codigo cubierto *antes* de su primera semilla
(destinos de salto por debajo de todas las semillas del rango), ese primer codigo
abre tambien unidad. La ultima unidad de un rango se recorta a su ultimo byte
cubierto: el span no reclama datos.

## Emisor (`tools/codegen_main.cpp`)

- `generate_auto` construye `unit_starts` por rango y reparte `covered_labels`
  con dos punteros. Las entradas de cada unidad son las semillas y entradas de
  bloque que caen dentro de su intervalo.
- Nombres por direccion, no por indice:
  - `psp_func_<ADDR>`: envoltorio despachable (lo que registra
    `register_function`).
  - `psp_body_<ADDR>`: cuerpo con la entrada densa (`switch`/tabla `L_`) y el
    `AotFastView` compartido.
  - En overlays se inserta el slug: `psp_func_memorycard_08AB5ED8`,
    `psp_body_memorycard_08AB5ED8` (`--slug modulo`).
- El cuerpo de cada unidad se escribe a un staging temporal y luego se concatena
  en partes. Cada parte declara solo las unidades destino que encadena; no
  incluye `generated_units.hpp` (una declaracion por unidad era ~1,9 MB y ~3 s
  por TU).
- Reparto:
  - `--part-bytes B` (por defecto 3 MB de cuerpo): partes contiguas en orden de
    direccion, equilibradas por bytes. `--part-bytes 0` = una unidad por fichero
    (solo depuracion).
  - `--parts N`: reparte las unidades en exactamente N partes por bytes
    acumulados, sin partir unidades.
  - El numero de partes y el rango/tamano de cada una salen en
    `auto_codegen_report.json` (`parts`, `part_manifest`) y en
    `generated_units.csv` (una fila por funcion: `address,span,part,unit_index,file,name`).
- Cada parte define `register_generated_part_<NNNN>` con los
  `register_generated_unit` y `register_function` de sus unidades. El
  `generated_registry.cpp` global queda diminuto: declara y llama al registro de
  cada parte. Los wrappers de imports siguen en el registro global.
- Encadenados directos: `unit_index_for_pc` (busqueda binaria en `unit_starts` +
  pertenencia a `covered_labels`) sigue resolviendo el id global; el simbolo del
  destino es por direccion. Si el destino no es entrada conocida se deja el PC
  exacto y decide el runtime.
- La entrada generada no llama `rt.unsupported` cuando el PC no es entrada de la
  unidad: sale sin tocar `ctx.pc` y el runtime resuelve el PC exacto.
- `--span` sigue aceptandose (compatibilidad con `generar.sh` y
  `generar_aot.sh`) pero no define la unidad: es el **tope maximo de unidad**.
  Una funcion mayor que el tope se parte en trozos de como mucho ~1,5x el tope,
  cortando en una entrada de bloque. `--span 0` desactiva el tope. Por defecto
  8 KB (en el EBOOT de PES 6 parte 6 de las 12.249 unidades); los overlays
  siguen pasando 0x20000.

## Runtime (`src/runtime.cpp`, `include/psprecomp/runtime.hpp`)

- Las tablas densas de unidades (`generated_units_`, `generated_unit_entries_`,
  `generated_unit_disabled_`, `generated_unit_address_`, `generated_unit_span_`)
  son `std::vector` dimensionados por el registro (~12.000 unidades).
- El mapa de 512 B de un solo nivel acertaba solo el **43,6% de las 100.485
  entradas** del EBOOT: varias funciones comparten pagina y la pagina solo podia
  apuntar a una. Ahora hay un **indice de dos niveles**, construido de forma
  perezosa en el primer despacho (y reconstruido si un override posterior
  envenena una unidad):

  ```
  page = (pc - page_base) >> 9
  page_begin[page] .. page_begin[page+1]  -> ids de las unidades que EMPIEZAN en la pagina
  page_prev[page]                         -> ultima unidad que empezo antes de la pagina
  ```

  El candidato es la ultima unidad de la lista que empieza en o por debajo del
  PC; si no hay ninguna, el predecesor que cruza la pagina. Como la particion es
  lineal y disjunta, ese predecesor es exactamente la unidad duena de cualquier
  PC cubierto. Resultado medido sobre el mismo corpus: **100.485/100.485
  entradas (100%)** resueltas en el camino rapido.
  Coste: 8 B por 512 B de texto guest (begin + prev) + 4 B por unidad, ~30 KiB
  para la ventana del EBOOT.
- `page_unit_fallback` se conserva para PCs en huecos o desajustes de entrada:
  reintenta la tabla exacta por PC, incrementa
  `generated_unit_page_fallbacks()` (sale como `page_fallbacks=` con
  `PSPRECOMP_REPORT_DISPATCH=1`) y solo si tampoco existe alli informa
  "invalid internal function entry". Con el indice exacto el contador queda a 0
  en el despacho normal.
- `invoke_chained_call` / `invoke_chained_unit` / `invoke_chained_direct`
  resuelven por el indice de dos niveles (o por id en el caso compile-time) y
  mantienen el camino exacto como respaldo. El despacho por overlay
  `(overlay_id, pc)` no cambia.
- La comprobacion de "encadenable" en `register_function` pasa de
  `recomp_unit_` a `psp_func_`; es el unico cambio de esa ruta.

## Cabecera de runtime

`runtime.hpp` ya no incluye `<filesystem>`, `<functional>` ni
`nid_registry.hpp`. Los servicios del host (`NidRegistry`, mapa HLE de
`std::function`, bindings de imports, game root) viven en un
`RuntimeHostState` opaco de `runtime.cpp`. Las partes generadas definen
`PSPRECOMP_AOT_GENERATED` antes de incluir la cabecera; el host no lo define y
sigue viendo la API completa. Medido en el telefono: TU trivial con la cabecera
AOT 1,43 s frente a 2,15 s con la cabecera de host (clang 21.1.8, -O1). La
ganancia grande es agrupar unidades: el coste fijo se paga por parte.

## Invariantes y comprobacion

`psp_recomp --auto` escribe en `auto_codegen_report.json`:

| campo | significado |
| --- | --- |
| `partitioning` | `function_seeds` |
| `covered_seeds`, `seeds_not_unit_start` | semillas cubiertas y cuantas no abren unidad (debe ser 0) |
| `coverage_missing_instructions` | cubiertas que no caen en ninguna unidad (debe ser 0) |
| `coverage_duplicate_instructions` | instruccion en dos unidades (debe ser 0) |
| `coverage_unreachable_instructions` | cubierta pero no alcanzable desde las entradas de su unidad con la misma condicion de parada que el emisor (debe ser 0) |
| `coverage_truncated_instructions` | perdida porque una instruccion aun no bajada (VFPU/Syscall/Unsupported) corta el bloque: limitacion previa del emisor |
| `coverage_inline_delay_slots` | slots de retardo emitidos en linea (no estan en `covered_labels`) |
| `coverage_exact` | `missing=duplicate=unreachable=seeds_not_unit_start=0` |
| `parts`, `part_target_bytes`, `part_manifest` | partes generadas, objetivo y fichero/unidades/bytes/rango de cada una |
| `dispatch_entries`, `page_map_512_hits`, `two_level_hits` | modelo del despacho sobre las entradas reales (antiguo vs dos niveles) |
| `dropped_entry_labels` | entradas que no caen en ninguna unidad (debe ser 0) |
| `split_seed_units` | funciones partidas por el tope de `--span` |
| `max_unit_instructions`, `max_unit_span_bytes` | unidad mas grande |

`tools/check_corpus.py DIR` valida sin fiarse del informe: simbolos
`psp_func_<addr>`/`psp_body_<addr>` coherentes con la direccion, al menos un
`register_function` por unidad, etiqueta `L_` unica en todo el corpus, misma
cantidad de etiquetas que de registros, ids de unidad unicos entre partes,
`generated_units.csv` coherente y, si existe el informe, cobertura exacta y
numero de partes. En overlays (con `overlay.json`) acepta que no haya
`register_generated_unit`: el registro es exacto por `(overlay_id, pc)` y la
lista de unidades sale de `generated_units.csv`.

## Medidas (Termux aarch64, `nice -n 19 taskset -c 0-3`, clang 21.1.8)

EBOOT `assets/pes6_EBOOT.ELF` + `profiles/pes6/analysis/pes6_semillas_auto.csv`:

| metrica | valor |
| --- | --- |
| semillas / cubiertas / entradas | 12.249 / 380.278 / 100.485 |
| unidades | 12.259 (12.249 semillas + 6 funciones partidas) |
| partes (objetivo 3 MB) | **17** |
| cuerpo mayor de parte | 3.080.354 B; fichero 3,48-3,84 MB |
| generacion completa | 103,4 s |
| unidad mayor | 1.958 instrucciones / 8.400 B |
| cobertura | exacta (missing=duplicate=unreachable=0) |
| despacho antiguo (512 B, una unidad/pagina) | 43.794/100.485 = 43,58% |
| despacho de dos niveles | 100.485/100.485 = **100%** |
| compilacion -O1 parte 0000 | 354,5 s |
| compilacion -O1 parte 0001 | 359,4 s |
| compilacion -O1 parte 0016 | 299,7 s |
| total estimado | 17 x ~338 s = 95,7 min CPU -> **~24 min en 4 nucleos** |

Overlay `memorycard.ovl` (mismo pipeline):

| metrica | valor |
| --- | --- |
| semillas / unidades / entradas registradas | 398 / 401 / 5.199 |
| partes | 1 (2,79 MB de fichero) |
| generacion | 3 s |
| compilacion -O1 de la parte | 247,7 s |
| enlace con `psprecomp_core` | OK, 5.199 funciones registradas |
| `0x08AB5ED8` | `psp_func_memorycard_08AB5ED8`, `has_function` = true |

## Modear una funcion

Cada funcion sigue teniendo simbolo propio y entrada de registro propia. Para
cambiar una funcion se localiza su parte con `tools/donde.py` (repo padre), que
lee `generated_units.csv` y `part_manifest` y dice `psp_func_<addr>` y el
`generated_part_NNNN.cpp` real; se recompila o parchea esa parte. La unidad no
depende del resto del corpus y su `register_function` es por direccion.

## Compatibilidad

- El corpus viejo (buckets de 8 KB / 128 KB, `recomp_unit_NNNN`) sigue
  compilando y despachando: `register_generated_unit(unit, address, span, ...)`
  mantiene su firma. `check_corpus.py` reconoce tambien
  `generated_unit_*.cpp`.
- `generar.sh` (EBOOT, sin `--span`) usa el tope por defecto de 8 KB;
  `generar_aot.sh`/`extraer_overlays.py` pasan 0x20000 para overlays y
  `--slug <modulo>` para que los simbolos no choquen entre modulos.
- Los ids de unidad siguen siendo el indice en orden ascendente de direccion,
  ahora repartidos entre partes. `PES6_AOT_FAST_UNITS` del perfil apunta a
  indices, no a direcciones, y hay que recalcularlo si se quiere compilar una
  funcion caliente aparte.
- `psprecomp_tests` cubre el indice de dos niveles: cuatro unidades de 32 B en
  la misma pagina, despacho de las cuatro y `page_fallbacks == 0`.
