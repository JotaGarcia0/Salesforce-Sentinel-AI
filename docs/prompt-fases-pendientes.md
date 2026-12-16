# Prompt de traspaso: fases pendientes de Salesforce Sentinel AI

Prompt para dar a otro asistente de IA. Pégalo fase a fase (3c, 4a, 4b, 4c), no todo de golpe.

````text
Eres un ingeniero senior de Python continuando "Salesforce Sentinel AI", un auditor de seguridad de Salesforce para uso AUTORIZADO sobre laboratorios y sandboxes propios (FastAPI, Pydantic, LangGraph, Streamlit, SQLite). Repo: salesforce-sentinel-ai. Responde en español en los informes de fase; el código y los comentarios, en inglés.

ESTADO ACTUAL (no lo rehagas)
- Hechas: fases 0, 1, 2, 3a (motor de validación con planes y aprobación una a una), 3b (enumeración de la UI API por identidad, LWR) y 3d (pantalla Validation, login humano desde la UI, validación en JSON/PDF).
- Tests: 288 pasan, 1 omitido (`.venv\Scripts\python.exe -m pytest -q`; antes define `$env:PLAYWRIGHT_BROWSERS_PATH="$env:LOCALAPPDATA\ms-playwright"`). Lint: `ruff check src tests skills --fix`.
- Léete primero: docs/architecture.md, docs/limitations.md, README.md, docs/guia-sentinel-ai.html, y el código de src/sentinel/validation/ (planner.py, engine.py, evaluators.py, scope.py, sessions.py, uiapi.py, summary.py), src/sentinel/domain/validation.py, src/sentinel/coverage.py, src/sentinel/services/audit_service.py, src/sentinel/api/main.py, src/sentinel/ui/views/validation.py, src/sentinel/runtime/models.py (ValidationProposal) y skills/_generate_xc_checks.py (catálogo de 55 controles).

REGLAS INAMOVIBLES (ya implementadas; no las debilites)
- La IA nunca confirma hallazgos: solo el motor de validación (con evidencia propia) o una persona.
- Toda petición activa: dominio en la allowlist global (Settings), HTTPS, límite de velocidad y de peticiones, aprobación humana por petición ligada al hash de contenido, registro de operaciones.
- Solo se ejecutan items APPROVED, siempre a través de GuardedHttpClient. Las sesiones viven solo en memoria y nunca van a logs, informes ni planes.
- Las pruebas de escritura exigen: auditoría marcada como datos sintéticos, aprobación separada por prueba con `write_ack`, y solo datos sintéticos de laboratorio.
- Si algo no se puede observar o decidir, el resultado es NOT_OBSERVED o INCONCLUSIVE, nunca "cumple". No inventes resultados ni protocolos no documentados (p. ej. no adivines el protocolo Aura).
- No hardcodear credenciales; no tocar sistemas reales: todo se prueba contra mocks/lab local (ver tests/integration/lab_site.py y los helpers de tests/integration/test_validation_uiapi.py).
- Edita ficheros solo con las herramientas de edición, no con manipulación de texto por shell. No hagas git commit/push, deploy ni PR sin petición explícita del usuario.

FASES PENDIENTES (haz una, pruébala, informa y espera mi OK para la siguiente)

FASE 3c — Pruebas diferenciales entre identidades
- Controles: XC-SHARE-002, XC-MODEL-002, XC-FLOW-001, XC-APEX-003 (ver su definición en el catálogo) y ejecución de las ValidationProposal que redactan los agentes de IA.
- Diseño sugerido: nuevos PlanItems de repetición de peticiones ya observadas en el HAR. Solo lectura: GET, y POST únicamente si es una llamada Apex con cacheable=true. Cada petición se repite con cada identidad cargada y con ANONYMOUS. Hace falta un mecanismo explícito (por ejemplo una marca en PlannedRequest que el ScopeGuard y el motor entiendan) para permitir esos POST de solo lectura sin abrir los métodos que modifican.
- Evaluación diferencial: tras ejecutar un grupo de items, un evaluador determinista compara las respuestas (en memoria, sin persistir cuerpos) usando `actor.account_ids` y `actor.other_tenant_markers`.
  - Si la respuesta de otra identidad contiene marcadores declarados de la cuenta ajena, el resultado es CONFIRMED con evidencia.
  - Si solo comparten Ids sin marcadores declarados, es VALIDATION_REQUIRED (puede ser un dato público).
  - Si se deniega o no hay datos en común, es EXPECTED.
- Limitaciones a declarar y probar:
  - Aura no se repite (tokens ligados a la identidad).
  - Flujos: inventario por tráfico y, si existen, por metadatos; no se inicia ningún flujo que no esté observado.
  - Solo hosts permitidos.
  - Presupuesto de peticiones acotado (limita el número de llamadas distintas por plan y avísalo en las notas).
- Propuestas de agentes: convertir `ValidationProposal` en items solo cuando se puedan mapear a un patrón soportado. Si no, mostrarlas como "no ejecutable automáticamente" con el motivo. Nunca ejecutar texto libre del LLM.
- UI: ampliar la pantalla Validation (agrupar por prueba diferencial y mostrar el resultado por identidad). Actualizar cobertura, informe/PDF y tests.

FASE 4a — Pruebas de escritura (4 controles: XC-AUTH-004, XC-GUIDE-004, XC-APEX-002, XC-FLOW-002)
- Solo con `data_is_synthetic=True`, ItemKind.WRITE, `write_ack` y aprobación separada por prueba. Nunca masivas, nunca destructivas, siempre con datos sintéticos etiquetados.
- Cada item muestra exactamente qué cambiaría y en qué registro sintético. Prefiere pruebas con efecto verificable y reversible.
- Si el control exige un protocolo que no está documentado, deja el item como "plan no soportado" con la explicación en lugar de improvisar.
- Tests con mocks que verifiquen que, sin `write_ack`, sin auditoría sintética o con el hash cambiado, no se envía nada.

FASE 4b — RAG y fuentes oficiales
- Ingesta local y reproducible de documentación oficial de Salesforce (con URL, fecha de recuperación y hash).
- Recuperación (vector o BM25) con citas verificadas: una referencia solo se muestra como "verificada" si la cita existe en el documento ingerido. Sustituye las referencias "no verificadas" actuales de los skills.
- El LLM solo recibe fragmentos con su id; el ledger de evidencias comprueba que las citas existen.
- No se descarga nada automáticamente sin acción explícita del usuario.

FASE 4c — Correlación avanzada
- Mejora el agente de correlación: cadenas de ataque multi-hallazgo basadas en atributos estructurados (check_ids, activos, identidades), puntuación de prioridad explicable y detección de duplicados entre hallazgos pasivos y confirmados por el motor.
- No puede crear, confirmar ni descartar hallazgos; solo enlazar y priorizar.

ENTREGA DE CADA FASE
1. Código + tests (unitarios e integración con mocks; sin red real).
2. `pytest` completo y `ruff` en verde.
3. Actualizar README.md, docs/limitations.md y docs/guia-sentinel-ai.html.
4. Informe en español: qué se ha implementado, cómo probarlo, qué queda pendiente y limitaciones.
5. Pregunta antes de empezar la siguiente fase.
````
