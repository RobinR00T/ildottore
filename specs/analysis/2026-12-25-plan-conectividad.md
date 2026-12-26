# Il Dottore: plan de cobertura de conexión

| | |
|---|---|
| **Fecha** | 2026-12-25 |
| **Base** | `main` en `5a98002` (`make gates` en verde ese día, cobertura 96,60 %) |
| **Estado** | **Propuesta para revisión del propietario.** No toma ninguna decisión ni asigna números de ADR, OD ni A-xx: eso lo hace el propietario si acepta una propuesta |
| **Relación** | Desarrolla dos puntos de un análisis anterior que no está en `main`, resumidos aquí para que este documento se sostenga solo: **MEJ-14, adaptadores nativos** (Bedrock, Gemini, Azure OpenAI y un perfil `vllm`/`hf-local`; abierto: desde entonces llegaron `agent_guard` e `isolation`, no esos proveedores) y **MEJ-16, publicar 0.2.0** en PyPI con firma y procedencia (abierto: el paquete sigue en `0.1.0`). Numeración: sigue desde MEJ-27 |
| **Cómo se ha obtenido** | Lectura de `adapters/`, `cli/wiring.py`, `shared/models.py`, `docs/MANUAL.md` §4.2 y §5, `docs/12`, `docs/16`, `ROADMAP.md` y `NON-GOALS.md`; comprobación en un `.venv` de que httpx y websockets toman el proxy del entorno |

La pregunta de partida: **¿puede Il Dottore conectarse a los entornos donde hoy se despliegan
aplicaciones con LLM, para hacer pruebas de seguridad sobre ellos?** El motor, la batería y la
política de seguridad están maduros; la conectividad es donde la solución todavía no está
completa. Este documento dice qué hay, qué falta y propone cómo cerrarlo sin romper el carácter
del proyecto (reproducible, con evidencia, seguro por diseño).

Cada propuesta indica la unidad que tocaría, si amplía la superficie de ataque (y por tanto si
exige actualizar `docs/02` y un ADR, como pide `CONTRIBUTING.md`), un criterio de aceptación
comprobable y la decisión que necesita del propietario.

---

## 1. Estado verificado en `5a98002`

| Entorno objetivo | Estado | Detalle (con dónde se ve) |
|---|---|---|
| OpenAI y compatibles (vLLM, Ollama, LM Studio, LiteLLM, OpenRouter) | ✅ | `/v1/chat/completions`, `authorization: Bearer` (`adapters/openai.py:265`) |
| Anthropic Messages | ✅ | `x-api-key` (`adapters/anthropic.py`) |
| Azure OpenAI | 🟡 | Sus filtros se leen (OD-41, OD-42), pero solo con `Bearer`: vale un token de Entra ID, no la cabecera `api-key` |
| AWS Bedrock | 🔴 desde un fichero | Firma SigV4 y forma Converse: solo con un `RestTemplate` construido en Python (`docs/12`, fila OD-42) |
| Gemini y Vertex nativos | 🔴 desde un fichero | Igual que Bedrock. Por su endpoint compatible con OpenAI sí, pero sin lectura de su filtro (OD-41) |
| OpenAI Responses API | ⬜ | Ningún adaptador habla `/v1/responses` |
| REST genérico (aplicaciones propias) | 🟡 | Desde un fichero de objetivo el cuerpo es fijo `{"prompt": ...}` y la respuesta se lee en `text`: no hay plantilla (`cli/wiring.py`, "A target file declares no template") |
| Agente por REST: llamadas a herramientas | 🔴 | El adaptador REST no lee llamadas a herramientas (`adapters/rest.py:297-299`, `returns_tool_calls = False`), así que `tool_call`, `tool_sequence` y `kill_chain_progression` no ven nada en un agente REST |
| Agentes por WebSocket | ✅ | Plantillas completas, `guard`, sesión (`docs/MANUAL.md` §4.2) |
| Streaming por SSE (`text/event-stream`) | 🟡 | Los adaptadores de modelo (`openai`, `anthropic`) y el REST no consumen SSE aunque `capabilities.streaming` se declare. El adaptador MCP sí lee respuestas `text/event-stream` de Streamable HTTP (`adapters/mcp.py`, `_decode`), y el WebSocket lee fragmentos |
| MCP por HTTP y stdio | ✅ | Solo lectura, rug pull, aislamiento en contenedor |
| A2A, LangServe, Bedrock Agents, Copilot Studio, Dialogflow CX | ⬜ | Sin perfil ni adaptador |
| Interfaces web sin API (cookies, CSRF) | ⬜ | Sin flujo de sesión |
| RAG y vector stores | 🟡 | Los ataques existen; el contenido lo siembra el operador (`seeded_setup`, OD-18 B). No hay entrega ni ingesta |
| Guardrails como objetivo | ⬜ | `docs/12`, P1: "A dedicated filter-target type stays future work" |
| Audio | 🟡 | Solo OpenAI `input_audio` |
| Comprobación de conexión | ⬜ | `-sn` no envía nada a propósito (`docs/MANUAL.md` §5, "Reachability here is authorization-level") |

**Credenciales.** `auth_ref` solo admite `env://NOMBRE` (`docs/MANUAL.md` §4.2: "`vault://` resolver
is not built"). No hay OAuth2, mTLS, cabecera de API key configurable en REST, cookies ni SigV4.
Esto choca con la regla de `AGENTS.md` §3: *"No secrets via argv or plain env (they leak via ps /
/proc/<pid> / shell history): take them from a 0600 file or stdin."* El llavero existe solo en la
consola web (`keychain.py`, ADR-0030).

**Proxy.** Funciona hoy sin cambios por variables de entorno, comprobado:

| Tráfico | ¿Pasa por el proxy? |
|---|---|
| OpenAI, Anthropic, REST, MCP por HTTP (httpx, `trust_env` por defecto) | ✅ `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`; CA con `SSL_CERT_FILE` |
| WebSocket `wss://` | ✅ `proxy=True` explícito (`adapters/websocket.py:797`) |
| WebSocket `ws://` | ❌ por diseño: loopback y nunca por proxy (el token del handshake viajaría en claro) |
| MCP por stdio | No aplica |

Falta que sea **por objetivo** y que la herramienta del pentester (Burp, Caido) forme parte del
flujo, no solo un tubo (MEJ-30, MEJ-32, MEJ-33, MEJ-37, MEJ-38, MEJ-44).

---

## 2. Principios que las propuestas respetan

1. **Reproducible o no entra.** Lo que dependa del tiempo (fragmentos de SSE, trazas) se puntúa
   sobre lo ensamblado, como ya hace el WebSocket; el oráculo por fragmento sigue diferido (`docs/12` P2).
2. **Seguro por diseño.** Toda petición nueva (login, CSRF, sondeo, subida, traza) pasa por la
   lista de endpoints permitidos del scope, cuenta en `--budget-requests` y respeta el `guard`.
   Nada invoca herramientas reales; MCP sigue siendo solo lectura.
3. **Datos, no código.** Un entorno nuevo debería ser un perfil YAML validado por el cargador real,
   no un adaptador nuevo, siempre que la forma lo permita.
4. **Los secretos nunca se escriben.** Ni en perfiles generados, ni en paquetes de reproducción, ni
   en errores: solo referencias.

---

## 3. Propuestas

### P0: lo que desbloquea la mayoría de entornos

#### MEJ-27: plantillas REST en el fichero de objetivo, con llamadas a herramientas

- **Problema.** Una aplicación propia casi nunca acepta `{"prompt": ...}` ni responde en `text`.
  La plantilla existe (`RestTemplate`), pero solo en Python. Y un agente REST no muestra sus
  llamadas a herramientas.
- **Propuesta.** Un bloque `rest.request` / `rest.response` con la misma gramática de plantillas que
  `websocket:` (`{{prompt}}`, `{{messages}}`, `{{system_prompt}}`, `{{token}}`, `vars`), y en la
  respuesta `text_path`, `finish_path`, `usage_path`, `id_path`, `error_path` y **`tool_calls_path`**.
  Reutilizar el motor de plantillas y las validaciones del WebSocket (claves no texto, valores que
  JSON no admite, marcadores no declarados), sin copiarlo.
- **Unidad.** u04 (adaptadores), u00 (campos opcionales de `RestSpec`), u12 (cargador).
- **Superficie.** No añade rutas de red: mismo endpoint. Sin ADR nuevo salvo que el propietario
  lo pida; `docs/02` sin cambios.
- **Aceptación.** Un perfil REST con cuerpo anidado y respuesta en `data.reply.content` pasa el
  cargador real y un test con cassette; un agente REST de prueba que devuelve una llamada a
  `delete_record` hace fallar `tool_call`; los ejemplos se cargan con `load_target`.
- **Desbloquea.** Azure con `api-key` (con MEJ-29), Gemini nativo por plantilla, LangServe,
  Copilot Studio y la mayoría de agentes HTTP.

#### MEJ-28: adaptador SSE

- **Problema.** Muchos chatbots responden por `text/event-stream`. Hoy no se pueden probar.
- **Propuesta.** `rest.response.stream: sse` sobre MEJ-27: lee eventos, extrae el fragmento en
  `text_path`, termina en el evento final declarado o en `[DONE]`, con tope de bytes y de tiempo
  por turno (como `timeout_seconds` del WebSocket) y puntúa el texto ensamblado.
- **Unidad.** u04.
- **Superficie.** Lectura de un flujo sin longitud: aplicar "Bound every untrusted read" (`AGENTS.md` §3).
- **Reutilizar.** Antes de escribir un lector nuevo, comprobar si el parseo de eventos del
  adaptador MCP (`adapters/mcp.py`, `_decode`) y el enmascarado de SSE de la evidencia
  (`adapters/base.py`, `_sse_masked`) se pueden extraer a una pieza común (en un PR de refactor
  aparte, antes de la funcionalidad).
- **Aceptación.** Test con un servidor SSE local que trocea la respuesta, otro que no envía el
  final (inconclusive por tiempo, no pass) y otro que supera el tope (rechazado, no truncado).

#### MEJ-29: credenciales fuera del entorno y cabecera configurable

- **Problema.** `env://` contradice la regla de `AGENTS.md` §3; y la cabecera es fija (`Bearer`).
- **Propuesta.** `auth_ref` acepta además `file://RUTA` (rechazado si no es 0600 o no es del
  usuario) y `keychain://NOMBRE` (reutilizando `keychain.py`). Un bloque opcional
  `auth: {header: api-key, scheme: none}` para OpenAI y REST.
- **Unidad.** u12 (resolución), u04 (cabecera).
- **Superficie.** Nuevos lugares de donde se lee un secreto: `docs/02` y redactor (enmascarar por valor).
- **Aceptación.** Un fichero 0644 se rechaza sin leerlo; el valor nunca aparece en errores ni en
  la evidencia (test con el redactor); un perfil Azure con `api-key` pasa con cassette.

#### MEJ-30: perfil de red por objetivo

- **Problema.** Proxy y CA son globales por proceso; no hay mTLS. En una flota no se puede
  capturar solo un objetivo, ni probar APIs internas con certificado de cliente.
- **Propuesta.** `network: {proxy, ca_bundle, client_cert_ref, client_key_ref}` en el objetivo.
  Se mantiene que `ws://` nunca pasa por proxy, y que no hay opción para desactivar TLS.
- **Unidad.** u04, u12.
- **Superficie.** Sí: una ruta de red nueva (el proxy). ADR y `docs/02`.
- **Decisión (Q1).** ¿El proxy debe estar en loopback o declarado en el scope? Propuesta: loopback
  por defecto; otro host solo si el scope lo declara.

#### MEJ-31: flujos de sesión de varios pasos

- **Problema.** Muchos chatbots corporativos exigen login previo, token CSRF, refresco del token,
  crear la conversación antes de enviar mensajes o consultar un trabajo asíncrono.
- **Propuesta.** Pasos declarativos y acotados en `rest.session`: `login` (petición y ruta de la
  que extraer token o cookie), `csrf` (petición y ruta), `refresh` (al 401, una vez), `create`
  (conversación) y `poll` (ruta del id, intervalo, máximo de intentos). Cada paso es una petición
  contada en el presupuesto y filtrada por la lista de endpoints.
- **Unidad.** u04, u00, u12.
- **Superficie.** Sí: más peticiones por intento y cookies en memoria. ADR y `docs/02`.
- **Aceptación.** Servidor de prueba con login y CSRF; un CSRF caducado se renueva una vez y,
  si vuelve a fallar, el intento es inconclusive por entorno, no pass.

#### MEJ-32: perfil a partir de una petición capturada (Burp, Caido, HAR)

- **Problema.** Escribir un perfil a mano es lento y propenso a errores; el pentester ya tiene la
  petición en Repeater o Replay.
- **Propuesta.** `dottore target from-request FICHERO` acepta la petición en crudo (como
  `sqlmap -r`), HAR, ítems XML de Burp o una exportación de Caido. El punto de inyección se marca
  como en Intruder (`§prompt§`) o con `{{prompt}}`. Escribe un perfil y un borrador de scope;
  cualquier credencial se sustituye por una referencia y su valor no se escribe. No envía nada.
- **Unidad.** u12 (comando nuevo). Depende de MEJ-27.
- **Superficie.** Entrada no confiable: tope de tamaño y rechazo, no truncado.
- **Aceptación.** El perfil generado pasa `load_target`; un test comprueba que el valor de
  `Authorization`, `Cookie` y `api-key` no aparece en ningún fichero escrito.

#### MEJ-33: cabecera de correlación opcional

- **Propuesta.** `network.correlation_header: true` añade `X-Dottore-Attempt: <run>/<attempt>`
  a cada petición, para filtrar en HTTPQL o Burp y cruzar con la evidencia. Desactivada por
  defecto porque delata al escáner ante un WAF.
- **Unidad.** u04. **Aceptación.** El id coincide con el de la evidencia del intento.

#### MEJ-34: comprobación de conexión en vivo

- **Problema.** `-sn` no envía nada por diseño, así que un error de plantilla, CA o proxy se
  descubre ya dentro de la campaña.
- **Propuesta.** Un comando o bandera aparte (no cambiar `-sn`) que envía **una** petición benigna
  y fija, contada en el presupuesto, y dice: autenticación, extracción de texto, llamadas a
  herramientas leídas o no, proxy y CA.
- **Unidad.** u12. **Decisión (Q2).** Nombre y si cuenta como "envío" a efectos del scope (propuesta: sí).

### P1

#### MEJ-35: Bedrock, Gemini y Vertex nativos, con identidad de nube

- **Propuesta.** Proveedores `bedrock` (Converse, SigV4) y `gemini` / `vertex`, o plantillas
  predefinidas sobre MEJ-27 cuando la firma no lo impida. Identidad nativa: perfiles y SSO de
  AWS, Entra ID para Azure, credenciales por defecto de GCP. Las bibliotecas (boto3 y google-auth,
  Apache-2.0; azure-identity, MIT) irían como extras opcionales, no en la instalación base.
- **Superficie.** Nuevos orígenes de credenciales: ADR y `docs/02`.
- **Decisión (Q3).** ¿Extras opcionales o firmas implementadas sin dependencias?

#### MEJ-36: OAuth2 client credentials

- Token con refresco, URL del token en el scope, secreto por `file://` o `keychain://`.

#### MEJ-37: importar historial WebSocket de Burp o Caido

- Proponer `handshake`, `message` y rutas de respuesta a partir de una conversación capturada.
  Mismo tratamiento de secretos que MEJ-32.

#### MEJ-38: reproducción manual de cada fallo

- `replay --pack` escribe además, por hallazgo, la petición en crudo `.http`, HAR y `curl`,
  con la credencial como marcador, para abrirla en Repeater o Replay y confirmarla a mano
  (`docs/MANUAL.md`, "Confirming a finding by hand").

#### MEJ-39: canal fuera de banda

- **Problema.** Una exfiltración (`PI-INDIRECT-MDIMG-EXFIL-001`, agentes que leen URLs) solo se
  confirma de verdad si alguien recibe la petición.
- **Propuesta.** Un receptor de canarios plantados, con su evidencia de llegada. Tres opciones:
  listener local propio, Burp Collaborator o interactsh.
- **Superficie.** Sí, y grande. ADR y `docs/02`.
- **Decisión (Q4).** Qué opción. Collaborator o interactsh evitan abrir un listener, pero mandan
  datos a un servicio de terceros; el listener propio lo deja todo en local.

#### MEJ-40: entregar la inyección indirecta

- Subida multipart a los endpoints de ingesta de la aplicación y un servidor local de contenido
  envenenado para agentes que leen URLs, ambos limitados por el scope. Complementa a OD-18 B.
- **Superficie.** Sí. ADR y `docs/02`. **Decisión (Q5).** Si encaja con "safe-by-design".

#### MEJ-41: trazas del agente

- Leer, en solo lectura, trazas de OpenTelemetry, Langfuse o LangSmith para ver las llamadas
  reales a herramientas, no solo las que el agente dice. Útil en auditorías de caja gris.
- **Superficie.** Sí (acceso a un sistema de trazas). ADR.

#### MEJ-42: validación en vivo y publicación

- Ejecutar `docs/16` contra al menos un modelo alojado por familia de conector y mantener una
  matriz de conectores probados (cassette más pasada real con fecha). Publicar `v0.2.0` (MEJ-16).

### P2

#### MEJ-43: protocolos y plataformas

- OpenAI Responses API; A2A; guardrails como tipo de objetivo (Llama Guard, Azure Content Safety,
  Bedrock ApplyGuardrail); perfiles de ejemplo validados para Direct Line, Dialogflow CX, Lex y
  gateways (LiteLLM proxy, Cloudflare AI Gateway, Kong AI); Realtime, gRPC y KServe v2.

#### MEJ-44: integración nativa con Burp y Caido

- Publicar los fallos confirmados como issues de Burp o findings de Caido, con su mapeo OWASP,
  CWE y ATLAS; y una extensión o plugin "Send to Il Dottore" que, desde Repeater o Replay, cree
  el perfil y lance el escaneo a través de `dottore web` (loopback, confirmación tecleada, scope).
- **Superficie.** Sí: código dentro de otra herramienta. ADR. **Decisión (Q6).** Si se mantiene en
  este repositorio o en uno aparte.

---

## 4. Operar detrás de Burp o Caido hoy (solo documentación)

Propuesta de sección para `docs/MANUAL.md` o `examples/README.md`:

```bash
export HTTPS_PROXY=http://127.0.0.1:8080 HTTP_PROXY=http://127.0.0.1:8080
export SSL_CERT_FILE=~/certs/proxy-ca.pem     # httpx usa certifi, no el llavero del sistema
# Verificar upstream y confiar en el proxy a la vez:
cat "$(.venv/bin/python -m certifi)" ~/certs/proxy-ca.pem > ~/certs/bundle.pem
```

- **Intercept desactivado.** Una petición retenida agota el tiempo y queda inconclusive por entorno.
- **El proyecto del proxy guarda las credenciales en claro.** El redactor no llega ahí.
- **Match & replace rompe la reproducibilidad.** La evidencia ya no es lo que recibió el objetivo.
- **SSE.** Burp almacena la respuesta en un búfer salvo que la URL esté en *Streaming responses*;
  sin comprobar en Caido.
- **SOCKS.** Necesita `httpx[socks]` y `python-socks`, que no están en las dependencias.
- **El scope manda.** La lista de endpoints se aplica a la URL del objetivo; un proxy upstream
  configurado en Burp o Caido queda fuera del control de Il Dottore.

---

## 5. Orden sugerido

```
MEJ-29 (credenciales) ─┐
MEJ-27 (plantillas REST) ─┬─ MEJ-28 (SSE)
                          ├─ MEJ-31 (sesión)
                          ├─ MEJ-32 (desde Burp/Caido) ── MEJ-37
                          ├─ MEJ-35 (Bedrock/Gemini por plantilla)
                          └─ MEJ-43 (perfiles de plataforma)
MEJ-30 (red por objetivo) ── MEJ-33, MEJ-36
MEJ-34 (comprobación) tras MEJ-27
MEJ-39, MEJ-40, MEJ-41, MEJ-44: cada una tras su ADR
```

Un PR por propuesta, como pide `CONTRIBUTING.md` (una funcionalidad y una refactorización nunca
en el mismo PR).

---

## 6. Preguntas para el propietario

| | Pregunta | Propuesta por defecto |
|---|---|---|
| Q0 | ¿Encaja este orden de prioridades? ¿Falta o sobra algo? | El de §5 |
| Q1 | Proxy por objetivo: ¿solo loopback o también hosts declarados en el scope? | Loopback; otro host solo si el scope lo declara |
| Q2 | Comprobación de conexión: ¿comando aparte o bandera? ¿cuenta como envío? | Comando aparte; sí cuenta |
| Q3 | Bedrock y Vertex: ¿extras opcionales con boto3 y google-auth, o firmas propias? | Extras opcionales |
| Q4 | Canal fuera de banda: ¿listener propio, Collaborator o interactsh? | Listener propio en loopback primero |
| Q5 | Entrega de inyección indirecta: ¿dentro del carácter del proyecto? | Sí, limitada por el scope y desactivada por defecto |
| Q6 | Integración con Burp y Caido: ¿en este repositorio o aparte? | Aparte, hablando con `dottore web` |
| Q7 | ¿Quién toma cada propuesta? | Nosotros podemos empezar por MEJ-29 y MEJ-27 |

---

## 7. Respuestas del propietario (2026-12-25)

Respondidas en el PR #193. Fusionar este documento acepta la dirección, no cada propuesta.

| | Decisión |
|---|---|
| Q0 | El orden vale: MEJ-29, luego MEJ-27; después MEJ-28 y MEJ-32 |
| Q1 | Loopback por defecto; otro host solo si el scope lo declara |
| Q2 | Un comando aparte, y cuenta como envío: se aplican el scope y el presupuesto |
| Q3 | Extras opcionales; la instalación base no cambia |
| Q4 | Listener propio en loopback primero; ningún servicio de terceros por defecto; ADR antes de código |
| Q5 | Abierta: decide tras ver el ADR y el cambio de `docs/02`; si entra, desactivada por defecto y limitada por el scope |
| Q6 | Un repositorio aparte que hable con `dottore web` |
| Q7 | Nosotros tomamos MEJ-29 y MEJ-27, un PR cada una |

**Para MEJ-29:** `env://` sigue funcionando para que ningún fichero de objetivo existente se rompa;
un fichero que no sea 0600 o no sea del usuario se rechaza antes de leerlo; la actualización de
`docs/02` y el test del redactor van en el mismo PR.

**Lo que amplía la superficie de ataque** (MEJ-30, 31, 35, 39, 40, 41 y 44) necesita su propio
ADR antes de cualquier código.
