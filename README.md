# Kubernetes Runtime Anomaly Detection Prototype

Этот репозиторий содержит исследовательский прототип ВКР для обнаружения аномалий поведения контейнеров во время выполнения в Kubernetes. Прототип объединяет локальный анализ eBPF-телеметрии, нейросетевую оценку поведенческой новизны и макроуровневую контекстную проверку событий с использованием сведений Kubernetes.

## Состав

- `src/proposed_bpf/agent/` - Go-агент узла, который получает события Tetragon, агрегирует окна поведения и передаёт их в аналитические сервисы.
- `src/proposed_bpf/local_model_service/` - локальный сервис инференса `Syscall2Vec + 1D-CNN + DeepSVDD`.
- `src/proposed_bpf/macro_agent/` - макроуровневая контекстная проверка и исследовательские графовые режимы.
- `src/proposed_bpf/graph_builder/` - построение графового среза окружения вокруг локального триггера.
- `src/proposed_bpf/ml_training/` - обучение и калибровка локальной модели.
- `scripts/` - сценарии запуска, проверки, оценки качества и замеров накладных расходов.
- `deploy/` - Dockerfile и Kubernetes-манифесты для внутрикластерного развёртывания.
- `configs/` - пример конфигурации runtime-контура.
- `artifacts/` - калибровочные профили, локальная модель и сводные отчёты повторных прогонов.
- `datasets/` - компактные демонстрационные JSONL-наборы.

## Рабочий режим

Основной подтверждённый режим прототипа:

- локальный уровень: `local`;
- макроуровень: `macro-context-only`;
- локальная модель: `syscall2vec_1dcnn_deepsvdd`.

Режимы `macro-graph-only` и `macro-graph-fusion` сохранены как исследовательские варианты для абляции и сравнения.

## Требования

Для локальных скриптов требуется Linux-хост с Python 3.13, `kubectl`, Docker и доступом к Kubernetes-кластеру. Для сборки Go-агента используется Dockerfile с многостадийной сборкой. Для замеров накладных расходов в кластере должен быть установлен `metrics-server`; манифест находится в `deploy/manifests/metrics-server.yaml`.

Подготовка Python-окружения:

```bash
python -m venv .venv
source .venv/bin/activate
pip install --extra-index-url https://download.pytorch.org/whl/cpu -r requirements.txt
```

Файл `requirements.runtime.txt` используется при сборке runtime-образа из `deploy/docker/runtime.Dockerfile`.

## Развёртывание

Проверить формирование Kubernetes-манифеста:

```bash
python scripts/deploy_incluster_runtime.py --dry-run
```

Собрать runtime-образ и образ агента:

```bash
python scripts/deploy_incluster_runtime.py --build
```

Для публикации образов в registry, доступный кластеру, укажите собственные теги:

```bash
python scripts/deploy_incluster_runtime.py \
  --build \
  --push \
  --python-runtime-image registry.example.local:5000/thesis/prototype-runtime-python:dev \
  --agent-image registry.example.local:5000/thesis/prototype-agent:dev
```

Применить манифест:

```bash
python scripts/deploy_incluster_runtime.py \
  --runtime-namespace prototype-runtime \
  --workload-namespace google-boutique \
  --python-runtime-image registry.example.local:5000/thesis/prototype-runtime-python:dev \
  --agent-image registry.example.local:5000/thesis/prototype-agent:dev \
  --image-pull-policy IfNotPresent \
  --apply
```

## Проверки

Посмотреть доступные режимы управляющего CLI:

```bash
python scripts/prototype_cli.py modes
```

Основной стендовый сравнительный прогон:

```bash
python scripts/run_live_shared_comparison.py \
  --incluster-runtime \
  --incluster-runtime-namespace prototype-runtime \
  --namespace google-boutique \
  --macro-runtime-mode macro-context-only \
  --local-model-type syscall2vec_1dcnn_deepsvdd \
  --local-runtime-mode local \
  --output artifacts/reports/live_shared_comparison.json
```

Проверка адаптации к легитимному дрейфу:

```bash
python scripts/run_drift_adaptation_validation.py \
  --runtime-namespace prototype-runtime \
  --output artifacts/reports/drift_adaptation_validation.json
```

Внешняя проверка на Atomic-сценариях:

```bash
python scripts/run_atomic_red_validation.py \
  --incluster-runtime \
  --incluster-runtime-namespace prototype-runtime \
  --namespace atomic-red \
  --macro-runtime-mode macro-context-only \
  --local-model-type syscall2vec_1dcnn_deepsvdd \
  --local-runtime-mode local \
  --output artifacts/reports/atomic_red_validation.json
```

Замер накладных расходов:

```bash
python scripts/run_overhead_benchmark.py \
  --workload-mode namespace-wide-demo \
  --capture-scope namespace-wide \
  --macro-runtime-mode macro-context-only \
  --output artifacts/reports/overhead_namespace_demo.json
```

## Артефакты результатов

Сводные отчёты повторных прогонов находятся в `artifacts/reports/**`. Основные файлы:

- `artifacts/reports/repeats_2026-04-29/live_full_context_repeats_summary.json`;
- `artifacts/reports/repeats_2026-04-29/atomic_context_repeats_summary.json`;
- `artifacts/reports/repeats_2026-04-29/graph_replay_ablation_repeats_summary.json`;
- `artifacts/reports/repeats_2026-04-29/overhead_idle_repeats_summary.json`;
- `artifacts/reports/repeats_2026-04-28/live_macro_value_context_repeats_summary.json`.

Калибровки и модель, используемые runtime-контуром, находятся в `artifacts/calibration/` и `artifacts/models/local/`.
