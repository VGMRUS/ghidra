"""Informes de progreso porcentual para procesos largos.

El análisis de un binario grande (desensamblado, recuperación de
funciones, tablas, puntos fijos) puede tardar minutos sin dar ninguna
señal. Este módulo añade un canal de progreso cooperativo y barato:

* :class:`ProgressTracker` reparte el trabajo en **fases ponderadas**
  (p. ej. ``{"desensamblado": 55, "funciones": 16, ...}``) y emite
  ``callback(percent, phase, detail)`` cuando el porcentaje entero
  cambia (con un intervalo mínimo entre emisiones). El porcentaje
  emitido es monótono no decreciente y siempre termina en 100.
* ``Analyzer(..., progress=...)`` y ``Analyzer.print_function(...,
  progress=...)`` aceptan ``None`` (informe por defecto a ``stderr``
  con :func:`resolve_progress`; ``MINGHIDRA_PROGRESS=0`` lo
  desactiva), ``False`` (mudo), un callback o un tracker construido.
* :class:`StderrProgress` es un callback listo para CLI: barra en
  ``stderr`` con ``\\r`` en terminales y líneas cuando no hay tty,
  tiempo transcurrido en cada línea y un heartbeat que reimprime el
  estado si no hay novedades (si el detalle deja de cambiar durante
  varios heartbeats, el proceso está atascado exactamente ahí).
* :func:`iter_progress` envuelve cualquier iterable largo en bucles
  propios (censos, barridos) sin tocar el código que lo consume.

Sin callback el tracker no hace nada observable: el coste es una
comparación por actualización, y las actualizaciones son por trozo de
trabajo (chunk/sección), nunca por instrucción.
"""

from __future__ import annotations

import os
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator, Mapping
from typing import TypeVar

#: Firma del callback de progreso: ``(porcentaje 0..100, fase, detalle)``.
ProgressCallback = Callable[[float, str, str], None]

T = TypeVar("T")


class ProgressTracker:
    """Reparte un proceso en fases ponderadas y emite porcentajes.

    ``phases`` puede ser un mapping ``nombre -> peso`` o un iterable de
    nombres (peso igual para todas). Una fase no declarada se registra
    con peso 1 al empezar; el porcentaje emitido nunca retrocede aunque
    el total crezca (se emite el máximo alcanzado).

    Ejemplo::

        def analizar(progress=None):
            t = coerce_progress(progress, {"desensamblar": 3, "funciones": 1})
            t.begin("desensamblar")
            for i, section in enumerate(sections):
                ...
                t.update((i + 1) / len(sections), section.name)
            t.begin("funciones")
            ...
            t.finish()
    """

    def __init__(
        self,
        callback: ProgressCallback | None = None,
        phases: Mapping[str, float] | Iterable[str] | None = None,
        *,
        min_interval: float = 0.1,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.callback = callback
        self.phase_weights: dict[str, float] = {}
        if phases is not None:
            if isinstance(phases, Mapping):
                for name, weight in phases.items():
                    if weight and weight > 0:
                        self.phase_weights[str(name)] = float(weight)
            else:
                for name in phases:
                    self.phase_weights.setdefault(str(name), 1.0)
        self._total_weight = sum(self.phase_weights.values())
        self._completed_weight = 0.0
        self._finished_phases: set[str] = set()
        self._current_phase = ""
        self._current_weight = 0.0
        self._local_fraction = 0.0
        self._detail = ""
        #: Porcentaje actual (0..100), monótono no decreciente.
        self.percent = 0.0
        self._last_emitted_int = -1
        self._last_emit_time = float("-inf")
        self._min_interval = max(0.0, float(min_interval))
        self._clock = clock
        self._started = False

    # -- API de fases ---------------------------------------------------

    def declare(self, phases: Mapping[str, float] | Iterable[str]) -> None:
        """Registra los pesos de las fases previstas (antes de ``begin``)."""
        if isinstance(phases, Mapping):
            items = [(str(name), float(weight)) for name, weight in phases.items()]
        else:
            items = [(str(name), 1.0) for name in phases]
        for name, weight in items:
            if weight > 0 and name not in self.phase_weights:
                self.phase_weights[name] = weight
        self._total_weight = sum(self.phase_weights.values())

    def begin(self, phase: str, detail: str = "") -> None:
        """Empieza ``phase``; completa automáticamente la anterior."""
        phase = str(phase)
        if phase == self._current_phase:
            if detail:
                self._detail = detail
                self._emit(force=False)
            return
        self._complete_current()
        self._current_phase = phase
        if phase in self._finished_phases:
            # Repetir una fase ya completada (p. ej. una segunda pasada
            # de recuperación) no vuelve a contar su peso.
            self._current_weight = 0.0
        else:
            weight = self.phase_weights.get(phase)
            if weight is None:
                weight = 1.0
                self.phase_weights[phase] = weight
                self._total_weight += weight
            self._current_weight = weight
        self._local_fraction = 0.0
        self._detail = detail
        self._started = True
        self._emit(force=True)

    def update(
        self, fraction: float, detail: str = "", *, force: bool = False
    ) -> None:
        """Fija el avance dentro de la fase actual (0..1, monótono).

        ``force=True`` emite aunque el % entero no cambie (para que el
        detalle «qué está haciendo ahora» se vea en bucles largos).
        """
        fraction = min(1.0, max(0.0, float(fraction)))
        if fraction > self._local_fraction:
            self._local_fraction = fraction
        if detail:
            self._detail = detail
        self._emit(force=force)

    def advance(
        self, done: float, total: float, detail: str = "", *, force: bool = False
    ) -> None:
        """``update(done / total)`` tolerante a ``total <= 0``."""
        if total and total > 0:
            self.update(done / total, detail, force=force)
        elif detail:
            self._detail = detail
            self._emit(force=False)

    def finish(self, detail: str = "") -> None:
        """Completa todo y emite el 100 % final."""
        if detail:
            self._detail = detail
        self._complete_current()
        self._local_fraction = 1.0
        percent = 100.0
        if percent < self.percent:
            percent = self.percent
        self.percent = percent
        self._emit(force=True)

    # -- internos ---------------------------------------------------------

    def _complete_current(self) -> None:
        if not self._current_phase or self._current_phase in self._finished_phases:
            return
        self._completed_weight += self._current_weight
        self._finished_phases.add(self._current_phase)
        self._current_weight = 0.0
        self._local_fraction = 0.0
        self._detail = ""

    def _compute_percent(self) -> float:
        if self._total_weight <= 0:
            return self.percent
        raw = (
            self._completed_weight + self._current_weight * self._local_fraction
        ) / self._total_weight * 100.0
        raw = min(100.0, max(0.0, raw))
        # Monotonicidad: una fase tardía no puede hacer retroceder el %.
        return max(raw, self.percent) if self._started else raw

    def _emit(self, *, force: bool) -> None:
        self.percent = self._compute_percent()
        if self.callback is None:
            return
        as_int = int(self.percent)
        if not force:
            if as_int == self._last_emitted_int and self.percent < 100.0:
                return
            now = self._clock()
            if now - self._last_emit_time < self._min_interval and as_int == self._last_emitted_int:
                return
        self._last_emitted_int = as_int
        self._last_emit_time = self._clock()
        self.callback(self.percent, self._current_phase, self._detail)


def coerce_progress(
    progress: ProgressCallback | ProgressTracker | None,
    phases: Mapping[str, float] | Iterable[str] | None = None,
) -> ProgressTracker:
    """Normaliza ``progress`` a un tracker (``None`` = tracker mudo)."""
    if isinstance(progress, ProgressTracker):
        if phases and not progress.phase_weights:
            for name, weight in (
                phases.items()
                if isinstance(phases, Mapping)
                else ((name, 1.0) for name in phases)
            ):
                progress.phase_weights[str(name)] = float(weight)
            progress._total_weight = sum(progress.phase_weights.values())
        return progress
    callback = progress if callable(progress) else None
    return ProgressTracker(callback, phases)


class StderrProgress:
    """Callback de progreso para CLI: barra en ``stderr``.

    En una terminal reescribe la línea con ``\\r``; si la salida no es
    tty (pipes, logs) escribe una línea por cambio de fase y cada 10 %.
    Al llegar al 100 % cierra la línea.  Cada emisión lleva el tiempo
    transcurrido (``(12s)``).  Un hilo heartbeat reimprime el estado
    cada ``heartbeat`` segundos si no hubo novedades: es la prueba de
    vida que distingue "trabajando en X" de "atascado en X".
    """

    def __init__(
        self, stream=None, *, width: int = 36, heartbeat: float = 5.0
    ) -> None:
        self._stream = stream if stream is not None else sys.stderr
        self._width = max(4, int(width))
        try:
            self._tty = bool(self._stream.isatty())
        except Exception:
            self._tty = False
        self._last_int = -1
        self._last_phase = None
        self._last_write = 0.0
        self._closed = False
        self._heartbeat_interval = float(heartbeat) if heartbeat else 0.0
        self._lock = threading.Lock()
        self._state: tuple[float, str, str] = (0.0, "", "")
        self._last_call = 0.0
        self._started_at: float | None = None
        self._finished = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def __call__(self, percent: float, phase: str, detail: str = "") -> None:
        percent = min(100.0, max(0.0, float(percent)))
        phase = str(phase)
        detail = str(detail)
        with self._lock:
            now = time.monotonic()
            if self._started_at is None:
                self._started_at = now
            self._state = (percent, phase, detail)
            self._last_call = now
            if percent >= 100.0:
                self._finished = True
            elif self._finished:
                # Reutilizado tras un 100 % previo: nueva operación.
                self._finished = False
                self._closed = False
                self._started_at = now
            self._ensure_thread_locked()
            # El tracker ya filtró (duplica % salvo force): aquí manda
            # el gate de escritura (hitos/fase/1s en no-tty).
            self._write_locked(percent, phase, detail, force=True)
        if percent >= 100.0:
            self._stop.set()

    def close(self) -> None:
        """Detiene el hilo heartbeat (idempotente; reutilizable)."""
        self._stop.set()
        thread = self._thread
        if (
            thread is not None
            and thread.is_alive()
            and thread is not threading.current_thread()
        ):
            thread.join(timeout=2.0)

    def _ensure_thread_locked(self) -> None:
        if self._heartbeat_interval <= 0 or self._finished:
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop = threading.Event()
        self._thread = threading.Thread(
            target=self._heartbeat_loop, name="minghidra-progress", daemon=True
        )
        self._thread.start()

    def _heartbeat_loop(self) -> None:
        stop = self._stop
        slice_s = (
            min(0.5, self._heartbeat_interval) if self._heartbeat_interval else 0.5
        )
        while not stop.wait(slice_s):
            with self._lock:
                if self._finished or stop.is_set():
                    return
                if self._last_call and (
                    time.monotonic() - self._last_call
                    >= self._heartbeat_interval
                ):
                    percent, phase, detail = self._state
                    self._write_locked(
                        percent, phase, detail, force=True, heartbeat=True
                    )
                    self._last_call = time.monotonic()

    def _write_locked(
        self,
        percent: float,
        phase: str,
        detail: str,
        *,
        force: bool,
        heartbeat: bool = False,
    ) -> None:
        as_int = int(percent)
        filled = int(round(self._width * percent / 100.0))
        bar = "#" * filled + "-" * (self._width - filled)
        label = phase
        if detail:
            label = f"{label} {detail}".strip()
        if self._started_at is not None:
            label = f"{label} ({time.monotonic() - self._started_at:.0f}s)"
        if self._tty:
            self._stream.write(f"\r[{bar}] {percent:5.1f}% {label}")
            self._stream.flush()
            if percent >= 100.0 and not self._closed:
                self._stream.write("\n")
                self._stream.flush()
                self._closed = True
            return
        phase_changed = phase != self._last_phase
        milestone = as_int % 10 == 0 or percent >= 100.0
        now = time.monotonic()
        # force (bucles largos / heartbeat): como mucho una línea por
        # segundo, para que un pipe/tail tampoco parezca colgado.
        if (
            heartbeat
            or phase_changed
            or (milestone and as_int != self._last_int)
            or (force and now - self._last_write >= 1.0)
        ):
            self._stream.write(f"[{bar}] {percent:5.1f}% {label}\n")
            self._stream.flush()
            self._last_write = now
        self._last_int = as_int
        self._last_phase = phase


def resolve_progress(
    progress=None,
    phases: Mapping[str, float] | Iterable[str] | None = None,
) -> tuple[ProgressTracker, bool]:
    """Normaliza el ``progress`` de ``Analyzer``/``print_function``.

    Devuelve ``(tracker, owned)``; ``owned`` es True cuando el
    callback lo creó aquí (un :class:`StderrProgress`` por defecto,
    a ``stderr``) y debe cerrarse con :func:`close_progress` al
    terminar la operación.  Sin argumento explícito se informa
    siempre, salvo ``MINGHIDRA_PROGRESS=0``.  ``progress=False``
    desactiva los informes.
    """
    if progress is not None:
        return coerce_progress(progress, phases), False
    if os.environ.get("MINGHIDRA_PROGRESS") == "0":
        return coerce_progress(None, phases), False
    return coerce_progress(StderrProgress(), phases), True


def close_progress(tracker) -> None:
    """Cierra el callback de un tracker si sabe cerrarse (heartbeat)."""
    close = getattr(getattr(tracker, "callback", None), "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            pass


def iter_progress(
    iterable: Iterable[T],
    progress: ProgressCallback | ProgressTracker | None,
    phase: str = "",
    *,
    total: int | None = None,
    detail: Callable[[T], str] | None = None,
) -> Iterator[T]:
    """Envuelve un iterable largo informando del avance por elemento.

    ``total`` se infiere de ``len()`` si el iterable lo tiene. El
    tracker/callback recibe ``begin``/``update`` por elemento y un
    ``finish`` al agotar (solo si se creó el tracker aquí).
    """
    own_tracker = not isinstance(progress, ProgressTracker)
    tracker = coerce_progress(progress)
    if total is None:
        try:
            total = len(iterable)  # type: ignore[arg-type]
        except TypeError:
            total = None
    if phase:
        tracker.begin(phase)
    count = 0
    for item in iterable:  # type: ignore[union-attr]
        yield item
        count += 1
        if total:
            tracker.advance(count, total, detail(item) if detail else "")
    if own_tracker:
        tracker.finish()
