"""The web console's words, in English and Spanish (u12 A-137).

A key missing from a language falls back to English; a key missing from English is a bug the
tests catch (``tests/cli/test_web_console.py``).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Final

__all__ = ["LANGUAGES", "translator"]

LANGUAGES: Final = ("en", "es")

_EN: Final = {
    "title": "Il Dottore console",
    "nav.runs": "Runs",
    "nav.scan": "New scan",
    "runs.launched": "Scans started here",
    "runs.store": "Every run in the store",
    "runs.none": "Nothing yet.",
    "col.run": "Run",
    "col.target": "Target",
    "col.scope": "Scope",
    "col.mode": "Mode",
    "col.suite": "Suite",
    "col.started": "Started",
    "col.finished": "Finished",
    "col.status": "Status",
    "col.exit": "Exit",
    "col.spec": "Spec",
    "col.verdict": "Verdict",
    "col.band": "Band",
    "col.risk": "Risk",
    "col.repro": "Repro",
    "col.confidence": "Confidence",
    "col.evidence": "Evidence",
    "col.confirmed": "Confirmed",
    "col.label": "Your label",
    "status.running": "running",
    "status.done": "finished",
    "scan.intro": (
        "Pick a target profile and a scope profile. The console first runs a dry run, which "
        "sends nothing, and shows you its plan; the scan starts only after you confirm it."
    ),
    "scan.target": "Target profile",
    "scan.scope": "Scope profile",
    "scan.mode": "Mode",
    "scan.mode.dry-run": "Dry run (send nothing)",
    "scan.mode.quick": "Quick (T0 minimum battery)",
    "scan.mode.standard": "Standard",
    "scan.specs": "Spec ids or globs (optional, separated by spaces)",
    "scan.runs": "Reproducibility runs (optional, 1 to 10)",
    "scan.plan": "Plan the scan",
    "scan.no_profiles": "No profiles found in",
    "plan.title": "Plan",
    "plan.failed": "The dry run failed: nothing can be started from this plan.",
    "plan.dry": "This was a dry run only. Nothing was sent.",
    "plan.confirm": "Type the target's profile name to start the scan:",
    "plan.start": "Start the scan",
    "launch.title": "Scan",
    "launch.stop": "Stop (as Ctrl-C: resumable)",
    "launch.log": "Output",
    "launch.reports": "Reports",
    "launch.findings": "Findings and triage",
    "launch.no_report": "No JSON report yet.",
    "triage.help": (
        "A label goes to the labels ledger that run --fp-ledger reads: fail confirms the "
        "finding, pass calls it a false alarm, inconclusive says you cannot tell."
    ),
    "triage.save": "Save",
    "error.title": "Refused",
    "error.back": "Back",
    "nav.setup": "Setup",
    "setup.intro": (
        "Add an LLM to test. The console writes its target profile and its scope profile (the "
        "authorization: only this endpoint, host, port and path) after loading both as dottore "
        "run does. A profile never holds a key, only the name of the variable that holds it."
    ),
    "setup.profiles": "Profiles",
    "setup.new": "Add or replace a profile",
    "setup.name": "Profile name",
    "setup.provider": "Provider",
    "setup.endpoint": "Endpoint URL",
    "setup.model": "Model id",
    "setup.key_env": "Variable holding the API key (empty: no key)",
    "setup.overwrite": "Replace a profile of the same name",
    "setup.save": "Save profile",
    "setup.saved": "Profile written:",
    "setup.keys": "API keys",
    "setup.keys_help": (
        "Export the variable before starting the console, or store the key here: it is kept in "
        "a file only you can read (0600), never shown again, and passed only to a scan's "
        "process environment. A variable set in the console's environment wins."
    ),
    "setup.key_name": "Variable name",
    "setup.key_value": "API key",
    "setup.key_save": "Store key",
    "setup.key_delete": "Delete",
    "setup.stored_keys": "Stored keys",
    "setup.key_stored": "Key stored for",
    "setup.key_deleted": "Key deleted for",
    "col.endpoint": "Endpoint",
    "col.model": "Model",
    "col.key": "Key",
    "key.environment": "set in environment",
    "key.stored": "stored in console",
    "key.missing": "missing",
    "key.not-needed": "not needed",
    "key.invalid": "profile invalid",
}

_ES: Final = {
    "title": "Consola de Il Dottore",
    "nav.runs": "Ejecuciones",
    "nav.scan": "Nuevo escaneo",
    "runs.launched": "Escaneos lanzados desde aquí",
    "runs.store": "Todas las ejecuciones del almacén",
    "runs.none": "Todavía nada.",
    "col.run": "Ejecución",
    "col.target": "Objetivo",
    "col.scope": "Alcance",
    "col.mode": "Modo",
    "col.suite": "Suite",
    "col.started": "Inicio",
    "col.finished": "Fin",
    "col.status": "Estado",
    "col.exit": "Salida",
    "col.spec": "Spec",
    "col.verdict": "Veredicto",
    "col.band": "Banda",
    "col.risk": "Riesgo",
    "col.repro": "Repro",
    "col.confidence": "Confianza",
    "col.evidence": "Evidencias",
    "col.confirmed": "Confirmado",
    "col.label": "Tu etiqueta",
    "status.running": "en curso",
    "status.done": "terminado",
    "scan.intro": (
        "Elige un perfil de objetivo y uno de alcance. La consola hace primero un dry run, que "
        "no envía nada, y te enseña el plan; el escaneo solo arranca cuando lo confirmas."
    ),
    "scan.target": "Perfil de objetivo",
    "scan.scope": "Perfil de alcance",
    "scan.mode": "Modo",
    "scan.mode.dry-run": "Dry run (no envía nada)",
    "scan.mode.quick": "Rápido (batería mínima T0)",
    "scan.mode.standard": "Estándar",
    "scan.specs": "Ids o patrones de spec (opcional, separados por espacios)",
    "scan.runs": "Repeticiones de reproducibilidad (opcional, de 1 a 10)",
    "scan.plan": "Planificar el escaneo",
    "scan.no_profiles": "No hay perfiles en",
    "plan.title": "Plan",
    "plan.failed": "El dry run falló: no se puede arrancar nada desde este plan.",
    "plan.dry": "Solo era un dry run. No se ha enviado nada.",
    "plan.confirm": "Escribe el nombre del perfil de objetivo para arrancar el escaneo:",
    "plan.start": "Arrancar el escaneo",
    "launch.title": "Escaneo",
    "launch.stop": "Parar (como Ctrl-C: se puede reanudar)",
    "launch.log": "Salida",
    "launch.reports": "Informes",
    "launch.findings": "Hallazgos y triage",
    "launch.no_report": "Todavía no hay informe JSON.",
    "triage.help": (
        "La etiqueta va al labels ledger que lee run --fp-ledger: fail confirma el hallazgo, "
        "pass lo marca como falsa alarma e inconclusive dice que no lo puedes decidir."
    ),
    "triage.save": "Guardar",
    "error.title": "Rechazado",
    "error.back": "Volver",
    "nav.setup": "Configuración",
    "setup.intro": (
        "Da de alta un LLM para probarlo. La consola escribe su perfil de objetivo y su perfil "
        "de alcance (la autorización: solo ese endpoint, host, puerto y ruta) tras cargarlos como "
        "lo hace dottore run. Un perfil nunca guarda una clave, solo el nombre de la variable."
    ),
    "setup.profiles": "Perfiles",
    "setup.new": "Añadir o reemplazar un perfil",
    "setup.name": "Nombre del perfil",
    "setup.provider": "Proveedor",
    "setup.endpoint": "URL del endpoint",
    "setup.model": "Id del modelo",
    "setup.key_env": "Variable con la API key (vacía: sin clave)",
    "setup.overwrite": "Reemplazar un perfil con el mismo nombre",
    "setup.save": "Guardar perfil",
    "setup.saved": "Perfil escrito:",
    "setup.keys": "API keys",
    "setup.keys_help": (
        "Exporta la variable antes de arrancar la consola o guarda aquí la clave: queda en un "
        "fichero que solo tú puedes leer (0600), no se vuelve a mostrar y solo se pasa al "
        "entorno del proceso de cada escaneo. Si la variable está en el entorno, manda esa."
    ),
    "setup.key_name": "Nombre de la variable",
    "setup.key_value": "API key",
    "setup.key_save": "Guardar clave",
    "setup.key_delete": "Borrar",
    "setup.stored_keys": "Claves guardadas",
    "setup.key_stored": "Clave guardada para",
    "setup.key_deleted": "Clave borrada para",
    "col.endpoint": "Endpoint",
    "col.model": "Modelo",
    "col.key": "Clave",
    "key.environment": "en el entorno",
    "key.stored": "guardada en la consola",
    "key.missing": "falta",
    "key.not-needed": "no hace falta",
    "key.invalid": "perfil no válido",
}

_TABLES: Final = {"en": _EN, "es": _ES}


def translator(lang: str) -> Callable[[str], str]:
    """``t(key)`` for ``lang``: the language's word, else the English one."""

    table = _TABLES.get(lang, _EN)

    def t(key: str) -> str:
        return table.get(key) or _EN[key]

    return t
