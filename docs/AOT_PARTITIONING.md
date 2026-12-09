# Particion AOT por semillas (una unidad = una funcion guest)

`psp_recomp --auto` ya no trocea el programa en bloques de direccion fijos
(8 KB en el EBOOT, 128 KB en overlays). La particion es lineal **por semillas de
funcion**:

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
exactamente `covered_labels`.

Si un rango ejecutable tiene codigo cubierto *antes* de su primera semilla
(destinos de salto por debajo de todas las semillas del rango), ese primer codigo
abre tambien unidad. La ultima unidad de un rango se recorta a su ultimo byte
cubierto: el span no reclama datos.

## Que cambia en el emisor (`tools/codegen_main.cpp`)

- `generate_auto` construye `unit_starts` por rango y reparte `covered_labels`
  con dos punteros. Las entradas de cada unidad son las semillas y entradas de
  bloque que caen dentro de su intervalo.
- El identificador de unidad pasa a ser el indice en orden ascendente de
  semilla (0..N-1) y da nombre a `recomp_unit_NNNN` / `generated_unit_NNNN.cpp`
  y a `register_generated_unit_NNNN`.
- Los encadenados directos entre unidades resuelven la unidad destino con
  `unit_index_for_pc` (busqueda binaria en `unit_starts` + pertenencia a
  `covered_labels`), no con `(pc - base) / span`. Si el destino no es una
  entrada conocida se deja el PC exacto y decide el runtime.
- Cada `.cpp` declara **solo** las unidades destino que encadena. Ya no incluye
  `generated_units.hpp` (una declaracion por unidad, ~1,9 MB con 12k unidades):
  era ~3 s de compilacion por fichero.
- La entrada generada ya no llama `rt.unsupported` cuando el PC no es entrada de
  la unidad: sale sin tocar `ctx.pc` y el runtime resuelve el PC exacto.
- `--span` sigue aceptandose (compatibilidad con `generar.sh` y
  `generar_aot.sh`) pero ya no define la unidad: es el **tope maximo de unidad**.
  Una funcion mayor que el tope se parte en trozos de como mucho ~1,5x el tope,
  cortando en una entrada de bloque (o en la primera instruccion fuera del tope,
  que pasa a ser entrada del trozo siguiente). `--span 0` desactiva el tope.
  Por defecto 8 KB, que en el EBOOT de PES 6 parte solo 6 de las 12.249
  unidades. Los overlays siguen pasando 0x20000.

## Que cambia en el runtime (`src/runtime.cpp`, `include/psprecomp/runtime.hpp`)

- Las tablas densas de unidades (`generated_units_`, `generated_unit_entries_`,
  `generated_unit_disabled_`) pasan de `std::array<..., 512>` a `std::vector`
  dimensionado por el registro: con una unidad por funcion hay ~12.000.
- El despacho deja de asumir span uniforme. `register_generated_unit(unit,
  address, span, ...)` rellena el **mapa de paginas**:

  ```
  page = (pc - page_base) >> 9   ->  pagina -> id de unidad + 1 (0 = vacia)
  ```

  La tabla ocupa 4 bytes por cada 512 B de texto guest: 3.729 entradas (~14 KiB)
  para toda la ventana del EBOOT de PES 6. Se elimina la restriccion de "layout
  mixto" (spans distintos ya no desactivan el camino rapido).
- Varias unidades comparten pagina (una funcion tipica mide ~500-700 B). La
  pagina se queda con la unidad que **empieza mas abajo** dentro de ella. Si el
  PC no es entrada de esa unidad, la entrada generada sale sin tocar `ctx.pc` y
  `Runtime::page_unit_fallback` reintenta la tabla exacta por PC (y solo si
  tampoco existe alli informa "invalid internal function entry"). Contador de
  diagnostico: `Runtime::generated_unit_page_fallbacks()`, que tambien sale en
  `PSPRECOMP_REPORT_DISPATCH=1` como `page_fallbacks=`.

  Medido sobre el corpus del EBOOT: 93,6% de las unidades mide menos de una
  pagina (span mediano 40 B) y solo el **43,6% de las 100.485 entradas** cae en
  la unidad dueña de su pagina; el otro 56,4% pasa por el respaldo exacto. Es el
  compromiso de la granularidad de 512 B con una unidad por funcion: el despacho
  sigue siendo correcto (el respaldo ya existia) pero ese 56% paga sonda de
  pagina + sonda exacta. Si el despacho exterior mide peor que con buckets de
  8 KB, el siguiente paso natural es un indice de dos niveles (pagina -> tramo de
  la lista ordenada de unidades de esa pagina) o bajar la granularidad a 64 B.
- `invoke_chained_call` / `invoke_chained_unit` / `invoke_chained_direct`
  resuelven por pagina (o por id de unidad en el caso compile-time) y mantienen
  el camino exacto por PC como respaldo. El despacho por overlay `(overlay_id,
  pc)` no cambia.

## Invariantes y como se comprueban

`psp_recomp --auto` escribe en `auto_codegen_report.json`:

| campo | significado |
| --- | --- |
| `partitioning` | `function_seeds` |
| `coverage_missing_instructions` | cubiertas que no caen en ninguna unidad (debe ser 0) |
| `coverage_duplicate_instructions` | instruccion en dos unidades (debe ser 0) |
| `coverage_unreachable_instructions` | cubierta pero no alcanzable desde las entradas de su unidad con la misma condicion de parada que el emisor (debe ser 0) |
| `coverage_truncated_instructions` | perdida porque una instruccion aun no bajada (VFPU/Syscall/Unsupported) corta el bloque: limitacion previa del emisor, igual con buckets de 8 KB |
| `coverage_inline_delay_slots` | slots de retardo emitidos en linea (no estan en `covered_labels`) |
| `dropped_entry_labels` | entradas que no caen en ninguna unidad (debe ser 0) |
| `split_seed_units` | funciones partidas por el tope de `--span` |
| `max_unit_instructions`, `max_unit_span_bytes` | unidad mas grande |

Ademas, `tools/check_corpus.py DIR` valida el corpus sin fiarse del informe:
id/nombre coherente con el fichero, al menos una etiqueta y un
`register_function` por unidad, una etiqueta `L_` unica en todo el corpus, misma
cantidad de etiquetas que de registros y `register_generated_unit` presente con
su span.

## Medidas (Termux aarch64, `nice -n 19 taskset -c 0-3`, 1 hilo, clang 21.1.8)

EBOOT `assets/pes6_EBOOT.ELF` + `profiles/pes6/analysis/pes6_semillas_auto.csv`:

| metrica | valor |
| --- | --- |
| semillas | 12.249 |
| instrucciones cubiertas | 380.278 |
| entradas de bloque registradas | 100.485 |
| unidades | 12.259 (12.249 semillas + 6 funciones partidas) |
| generacion completa | 106 s |
| unidad mayor | 1.958 instrucciones / 8.400 B |
| mapa de paginas del runtime | 3.729 paginas (14,6 KiB) |
| coste fijo por TU | ~8,2-8,8 s (`#include "psprecomp/runtime.hpp"` a -O0 y -O1) |
| compilacion -O1 (18 unidades medidas) | 8,7 s (50 lineas) .. 17,4 s (4.775 lineas), media 10,4 s |
| compilacion -O0 (18 unidades medidas) | 8,3 s .. 12,1 s, media 9,3 s |
| compilacion de 30 unidades de muestra | todas rc=0, 0 errores |

El coste fijo lo domina el `runtime.hpp` del framework (incluye `<filesystem>`,
`<functional>` y `<unordered_map>`; en este telefono cada uno cuesta segundos).
Por eso el corpus completo a -O1 no es "minutos": 12.259 TU x ~10 s son horas
de CPU aunque cada unidad sea pequena (y el movil estaba ademas compartido con
dos PPSSPPHeadless). Lo que la particion arregla es el coste **por unidad**
(antes una unidad de 8 KB tardaba minutos y las de 128 KB de overlay mas). Si
hace falta reducir el total, las vias son agrupar varias unidades por TU (menos
coste fijo, menos granularidad de fichero) o adelgazar `runtime.hpp`.

## Modear una funcion

Una unidad es una funcion guest y vive en un unico `generated_unit_NNNN.cpp`.
Para cambiar una funcion basta recompilar (o parchear) ese fichero: su
`recomp_unit_NNNN` / `recomp_unit_NNNN_entry` y sus entradas registradas no
dependen del resto del corpus. `tools/donde.py` (repo padre) sigue dando el PC
-> ventana EBOOT/overlay; el nombre de fichero por 8 KB o 2 KB que imprime ya no
corresponde a esta particion.

## Compatibilidad

- El corpus viejo (buckets de 8 KB / 128 KB) sigue compilando y despachando
  contra el runtime nuevo: `register_generated_unit(unit, address, span, ...)`
  mantiene su firma y el mapa de paginas se rellena con ese span. Su brazo
  `default` sigue llamando `rt.unsupported` en el caso de entrada invalida.
- `generar.sh` (EBOOT, sin `--span`) usa el tope por defecto de 8 KB;
  `generar_aot.sh`/`extraer_overlays.py` pasan 0x20000 para los overlays y el
  renombrado `recomp_unit_N` -> `recomp_unit_ovl_<slug>_N` sigue funcionando,
  incluidas las declaraciones locales nuevas.
- Los ids de unidad ya no son `(pc - base) / span`: `generated_unit_NNNN.cpp`
  es la semilla numero NNNN en orden de direccion. `PES6_AOT_FAST_UNITS`
  (`99;93;15`) del perfil apunta a otras funciones y hay que recalcularlo.
- `psprecomp_tests` cubre el despacho por pagina: dos unidades en la misma
  pagina (spans distintos, ya no desactiva el camino rapido) y el respaldo a la
  tabla exacta con su contador.
