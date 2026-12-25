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
    "nav.schedules": "Schedules",
    "plan.limits": "Limits passed",
    "plan.engine_defaults": "the engine's defaults",
    "nav.todo": "TODO",
    "nav.workflow": "Statuses",
    "wf.title": "Workflow statuses",
    "wf.help": (
        "What the team did about a finding, apart from its verdict: fixed, or a risk accepted "
        "with a reason and an end date. Kept per target and spec in workflow.jsonl; the labels "
        "ledger run --fp-ledger reads does not change. Open statuses are not listed."
    ),
    "wf.none": "No finding is marked fixed or accepted yet.",
    "wf.target": "Target",
    "wf.status": "Status",
    "wf.reason": "Reason",
    "wf.until": "Accepted until",
    "wf.until_short": "until",
    "wf.when": "Recorded",
    "wf.change": "Change",
    "wf.save": "Save status",
    "wf.state.open": "open",
    "wf.state.fixed": "fixed",
    "wf.state.accepted_risk": "accepted risk",
    "wf.state.expired": "acceptance expired",
    "wf.state.reopened": "reopened (fails again)",
    "setup.key_store_file": "Keys are kept in the key file (0600).",
    "setup.key_store_secret": (
        "Keys are kept where secret://NAME reads them on this computer (the macOS keychain, or "
        "one 0600 file per key in ~/.config/ildottore/keys); profiles name them secret://NAME, "
        "so a teammate's copy reads the teammate's own key."
    ),
    "setup.key_store_keychain": (
        "Keys are kept in the macOS keychain (service ildottore); only their names are on disk."
    ),
    "nav.docs": "Docs",
    "nav.feedback": "Feedback",
    "scan.defaults_from": "The form starts from the defaults saved in",
    "limits.title": "Limits and spend",
    "limits.help": (
        "Empty means the engine's own default. A USD cap is turned into a token ceiling at the "
        "target profile's price (Setup, prices); the lower of it and a token ceiling applies."
    ),
    "limits.usd_cap": "Spend cap (USD)",
    "limits.budget_tokens": "Token ceiling",
    "limits.budget_requests": "Request ceiling",
    "limits.budget_wall": "Wall-clock ceiling (s)",
    "limits.rate": "Rate (requests/s)",
    "limits.concurrency": "Concurrency (specs)",
    "limits.timeout": "Timeout per attempt (s)",
    "limits.verbose": "Log detail",
    "limits.verbose.0": "Progress",
    "limits.verbose.1": "Progress and plan (-v)",
    "limits.verbose.2": "Everything (-vv)",
    "launch.log_help": "The scan's output, live.",
    "launch.follow": "Follow",
    "setup.defaults": "Scan defaults and spend limits",
    "setup.defaults_help": (
        "What every new scan and schedule starts from, so you do not type it each time. Saved "
        "in the console's work directory (0600)."
    ),
    "setup.defaults_save": "Save defaults",
    "setup.defaults_saved": "Defaults saved.",
    "setup.none": "(none)",
    "setup.prices": "Prices per profile",
    "setup.prices_help": (
        "US dollars per million input and output tokens, from the provider's price page. The "
        "console ships none, since they change; a USD cap needs the target's price."
    ),
    "setup.input_price": "Input (USD per 1M tokens)",
    "setup.output_price": "Output (USD per 1M tokens)",
    "setup.price_save": "Save price",
    "setup.price_saved": "Price saved for",
    "schedules.intro": (
        "A schedule starts a planned scan at a time, while this console runs. A time that "
        "passes with the console closed is recorded as missed; one due while another scan runs "
        "as busy. Each firing runs the dry run again first."
    ),
    "schedules.added": "Schedule saved:",
    "schedules.name": "Name",
    "schedules.when": "When",
    "schedules.next": "Next",
    "schedules.last": "Last",
    "schedules.every": "every",
    "schedules.daily": "daily at",
    "schedules.off": "off",
    "schedules.enable": "Enable",
    "schedules.disable": "Disable",
    "schedules.delete": "Delete",
    "schedules.new": "New schedule",
    "schedules.new_help": (
        "The scan is planned now (a dry run that must pass) and you type the target's profile "
        "name, as for a scan started by hand: that is the consent each firing relies on."
    ),
    "schedules.cadence": "Cadence",
    "schedules.at": "Time (HH:MM)",
    "schedules.weekday": "Weekday (weekly)",
    "schedules.every_hours": "Every N hours (every N hours)",
    "schedules.tz": "Local time of this computer:",
    "schedules.confirm": "Type the target's profile name to save the schedule",
    "schedules.save": "Plan and save the schedule",
    "cadence.daily": "Every day",
    "cadence.weekly": "Every week",
    "cadence.hours": "Every N hours",
    "weekday.0": "Monday",
    "weekday.1": "Tuesday",
    "weekday.2": "Wednesday",
    "weekday.3": "Thursday",
    "weekday.4": "Friday",
    "weekday.5": "Saturday",
    "weekday.6": "Sunday",
    "outcome.started": "started",
    "outcome.missed": "missed",
    "outcome.busy": "busy",
    "outcome.failed": "failed",
    "todo.mine": "My list",
    "todo.placeholder": "Something to do",
    "todo.add": "Add",
    "todo.toggle": "Done / not done",
    "todo.delete": "Delete",
    "todo.roadmap": "Console roadmap",
    "todo.roadmap_help": "What this version does (OD-78 closed on 2026-12-08).",
    "roadmap.state.done": "done",
    "roadmap.state.open": "open",
    "roadmap.runs": "Runs and findings of the store, read-only",
    "roadmap.scan": "Plan, confirm and start a scan; stop it as Ctrl-C",
    "roadmap.setup": (
        "Profiles for OpenAI, Anthropic, Ollama and OpenAI-compatible endpoints; API keys"
    ),
    "roadmap.settings": "Saved defaults, spend limits and a USD cap",
    "roadmap.live": "The scan's log, live",
    "roadmap.schedules": "Schedules, while the console runs",
    "roadmap.feedback": "Feedback and bug reports as prefilled GitHub issues",
    "roadmap.statuses": "Workflow statuses beside the verdict (fixed, accepted risk)",
    "roadmap.team": "Loopback only; a teammate reaches it through an SSH tunnel",
    "roadmap.keychain": "Keys in the macOS keychain, optional (--key-store keychain)",
    "roadmap.mcp": "dottore mcp: runs and findings for an assistant, read-only",
    "feedback.intro": (
        "Write a bug report, feedback or an idea. It is saved on this computer and you get a "
        "link to a new GitHub issue filled in with it; nothing is sent until you submit it "
        "there."
    ),
    "feedback.kind": "Kind",
    "feedback.kind.bug": "Bug",
    "feedback.kind.feedback": "Feedback",
    "feedback.kind.idea": "Idea",
    "feedback.title": "Title",
    "feedback.body": "Description",
    "feedback.body_help": "What you did, what you expected, what happened.",
    "feedback.environment": "Add the versions of Il Dottore and Python and the OS name",
    "feedback.masked": (
        "Masked before it is saved, as reports are: a stored key pasted here by mistake is hidden."
    ),
    "feedback.save": "Save and prepare the issue",
    "feedback.saved": "Saved in",
    "feedback.cut": "Too long for a link: the issue carries the start; the file keeps it all.",
    "feedback.open_issue": "Open the GitHub issue",
    "feedback.nothing_sent": "Nothing was sent: GitHub opens in a new tab for you to review it.",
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
    "nav.schedules": "Programación",
    "plan.limits": "Límites aplicados",
    "plan.engine_defaults": "los del motor por defecto",
    "nav.todo": "TODO",
    "nav.workflow": "Estados",
    "wf.title": "Estados de workflow",
    "wf.help": (
        "Lo que el equipo hizo con un hallazgo, aparte de su veredicto: corregido, o riesgo "
        "aceptado con motivo y fecha de fin. Se guarda por objetivo y spec en workflow.jsonl; el "
        "ledger de etiquetas que lee run --fp-ledger no cambia. Los abiertos no se listan."
    ),
    "wf.none": "Todavía no hay ningún hallazgo marcado como corregido o aceptado.",
    "wf.target": "Objetivo",
    "wf.status": "Estado",
    "wf.reason": "Motivo",
    "wf.until": "Aceptado hasta",
    "wf.until_short": "hasta",
    "wf.when": "Registrado",
    "wf.change": "Cambiar",
    "wf.save": "Guardar estado",
    "wf.state.open": "abierto",
    "wf.state.fixed": "corregido",
    "wf.state.accepted_risk": "riesgo aceptado",
    "wf.state.expired": "aceptación caducada",
    "wf.state.reopened": "reabierto (vuelve a fallar)",
    "setup.key_store_file": "Las claves se guardan en el fichero de claves (0600).",
    "setup.key_store_secret": (
        "Las claves se guardan donde secret://NOMBRE las lee en este equipo (el llavero de macOS, "
        "o un fichero 0600 por clave en ~/.config/ildottore/keys); los perfiles las nombran "
        "secret://NOMBRE, así que la copia de un compañero lee su propia clave."
    ),
    "setup.key_store_keychain": (
        "Las claves se guardan en el llavero de macOS (servicio ildottore); en disco solo sus "
        "nombres."
    ),
    "nav.docs": "Documentación",
    "nav.feedback": "Feedback",
    "scan.defaults_from": "El formulario empieza con los valores guardados en",
    "limits.title": "Límites y gasto",
    "limits.help": (
        "Vacío es el valor por defecto del motor. El tope en USD se convierte en un tope de "
        "tokens con el precio del perfil de objetivo (Configuración, precios); se aplica el "
        "menor entre ese y el tope de tokens."
    ),
    "limits.usd_cap": "Tope de gasto (USD)",
    "limits.budget_tokens": "Tope de tokens",
    "limits.budget_requests": "Tope de peticiones",
    "limits.budget_wall": "Tope de tiempo (s)",
    "limits.rate": "Ritmo (peticiones/s)",
    "limits.concurrency": "Concurrencia (specs)",
    "limits.timeout": "Timeout por intento (s)",
    "limits.verbose": "Detalle del log",
    "limits.verbose.0": "Progreso",
    "limits.verbose.1": "Progreso y plan (-v)",
    "limits.verbose.2": "Todo (-vv)",
    "launch.log_help": "La salida del escaneo, en vivo.",
    "launch.follow": "Seguir",
    "setup.defaults": "Valores por defecto y límites de gasto",
    "setup.defaults_help": (
        "Con lo que empieza cada escaneo y cada programación, para no escribirlo cada vez. Se "
        "guarda en el directorio de trabajo de la consola (0600)."
    ),
    "setup.defaults_save": "Guardar valores por defecto",
    "setup.defaults_saved": "Valores por defecto guardados.",
    "setup.none": "(ninguno)",
    "setup.prices": "Precios por perfil",
    "setup.prices_help": (
        "Dólares por millón de tokens de entrada y de salida, de la página de precios del "
        "proveedor. La consola no trae ninguno porque cambian; un tope en USD necesita el "
        "precio del objetivo."
    ),
    "setup.input_price": "Entrada (USD por 1M de tokens)",
    "setup.output_price": "Salida (USD por 1M de tokens)",
    "setup.price_save": "Guardar precio",
    "setup.price_saved": "Precio guardado para",
    "schedules.intro": (
        "Una programación arranca un escaneo planificado a una hora, mientras esta consola está"
        " abierta. Si la hora pasa con la consola cerrada, queda como perdida; si a la hora ya "
        "corre otro escaneo, como ocupada. Cada disparo repite antes el dry run."
    ),
    "schedules.added": "Programación guardada:",
    "schedules.name": "Nombre",
    "schedules.when": "Cuándo",
    "schedules.next": "Próxima",
    "schedules.last": "Última",
    "schedules.every": "cada",
    "schedules.daily": "cada día a las",
    "schedules.off": "desactivada",
    "schedules.enable": "Activar",
    "schedules.disable": "Desactivar",
    "schedules.delete": "Borrar",
    "schedules.new": "Nueva programación",
    "schedules.new_help": (
        "El escaneo se planifica ahora (un dry run que tiene que pasar) y escribes el nombre "
        "del perfil de objetivo, igual que al arrancarlo a mano: ese es el consentimiento del "
        "que tira cada disparo."
    ),
    "schedules.cadence": "Frecuencia",
    "schedules.at": "Hora (HH:MM)",
    "schedules.weekday": "Día (semanal)",
    "schedules.every_hours": "Cada N horas (cada N horas)",
    "schedules.tz": "Hora local de este ordenador:",
    "schedules.confirm": "Escribe el nombre del perfil de objetivo para guardar la programación",
    "schedules.save": "Planificar y guardar la programación",
    "cadence.daily": "Cada día",
    "cadence.weekly": "Cada semana",
    "cadence.hours": "Cada N horas",
    "weekday.0": "Lunes",
    "weekday.1": "Martes",
    "weekday.2": "Miércoles",
    "weekday.3": "Jueves",
    "weekday.4": "Viernes",
    "weekday.5": "Sábado",
    "weekday.6": "Domingo",
    "outcome.started": "arrancada",
    "outcome.missed": "perdida",
    "outcome.busy": "ocupada",
    "outcome.failed": "fallida",
    "todo.mine": "Mi lista",
    "todo.placeholder": "Algo que hacer",
    "todo.add": "Añadir",
    "todo.toggle": "Hecho / pendiente",
    "todo.delete": "Borrar",
    "todo.roadmap": "Roadmap de la consola",
    "todo.roadmap_help": "Lo que hace esta versión (OD-78 cerrada el 08/12/2026).",
    "roadmap.state.done": "hecho",
    "roadmap.state.open": "abierto",
    "roadmap.runs": "Ejecuciones y hallazgos del almacén, en solo lectura",
    "roadmap.scan": "Planificar, confirmar y arrancar un escaneo; pararlo como Ctrl-C",
    "roadmap.setup": (
        "Perfiles para OpenAI, Anthropic, Ollama y endpoints OpenAI-compatibles; API keys"
    ),
    "roadmap.settings": "Valores por defecto guardados, límites de gasto y tope en USD",
    "roadmap.live": "El log del escaneo, en vivo",
    "roadmap.schedules": "Programación, mientras la consola está abierta",
    "roadmap.feedback": "Feedback e informes de bug como issues de GitHub ya rellenadas",
    "roadmap.statuses": "Estados de workflow junto al veredicto (corregido, riesgo aceptado)",
    "roadmap.team": "Solo loopback; un compañero entra por un túnel SSH",
    "roadmap.keychain": "Claves en el llavero de macOS, opcional (--key-store keychain)",
    "roadmap.mcp": "dottore mcp: ejecuciones y hallazgos para un asistente, en solo lectura",
    "feedback.intro": (
        "Escribe un bug, un comentario o una idea. Se guarda en este ordenador y te da un "
        "enlace a una issue nueva de GitHub ya rellenada; no se envía nada hasta que la mandas "
        "tú allí."
    ),
    "feedback.kind": "Tipo",
    "feedback.kind.bug": "Bug",
    "feedback.kind.feedback": "Comentario",
    "feedback.kind.idea": "Idea",
    "feedback.title": "Título",
    "feedback.body": "Descripción",
    "feedback.body_help": "Qué hiciste, qué esperabas, qué pasó.",
    "feedback.environment": "Añadir las versiones de Il Dottore y Python y el sistema operativo",
    "feedback.masked": (
        "Se enmascara antes de guardarse, como los informes: una clave guardada pegada aquí por"
        " error queda oculta."
    ),
    "feedback.save": "Guardar y preparar la issue",
    "feedback.saved": "Guardado en",
    "feedback.cut": (
        "Demasiado largo para un enlace: la issue lleva el principio y el fichero lo guarda entero."
    ),
    "feedback.open_issue": "Abrir la issue en GitHub",
    "feedback.nothing_sent": (
        "No se ha enviado nada: GitHub se abre en otra pestaña para que la revises."
    ),
}

_TABLES: Final = {"en": _EN, "es": _ES}


def translator(lang: str) -> Callable[[str], str]:
    """``t(key)`` for ``lang``: the language's word, else the English one."""

    table = _TABLES.get(lang, _EN)

    def t(key: str) -> str:
        return table.get(key) or _EN[key]

    return t
