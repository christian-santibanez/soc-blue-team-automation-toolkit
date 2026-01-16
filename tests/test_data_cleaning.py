from pathlib import Path

from data_cleaning import load_and_clean_excel, sanitize_text_cell


def test_sanitize_text_cell_prevents_excel_injection() -> None:
    assert sanitize_text_cell("=1+1").startswith("'")
    assert sanitize_text_cell("+SUM(A1:A2)").startswith("'")
    assert sanitize_text_cell("Normal text") == "Normal text"


def test_load_and_clean_excel(tmp_path: Path) -> None:
    path = tmp_path / "evidence.xlsx"

    # Crear un pequeño Excel con pandas para reutilizar la misma librería que en el código
    import pandas as pd  # type: ignore

    df = pd.DataFrame(
        [
            {"user": "alice", "note": "=CMD('malicious')"},
            {"user": "bob", "note": "ok"},
            {"user": "bob", "note": "ok"},  # duplicado
        ]
    )
    df.to_excel(path, index=False)

    rows = load_and_clean_excel(str(path))
    # Debe eliminar duplicados, quedando 2 filas
    assert len(rows) == 2
    # Comprobar que ninguna nota resultante comienza con un prefijo peligroso
    # (=, +, -, @) sin estar escapada con apóstrofo.
    note_values = {str(r["note"]) for r in rows}
    for v in note_values:
        if not v:
            continue
        if v[0] in "=+-@":
            assert v.startswith("'"), f"Unsafe Excel-like formula not escaped: {v!r}"
