# Deployment Manifests

Kubernetes манифесты для инфраструктуры:

1. `tetragon/`: Политики (TracingPolicy) для сбора данных.

Ранние манифесты для отдельных атакующих pod'ов выведены из основного контура вместе с устаревшим attack-кодом и больше не рассматриваются как часть канонической конфигурации прототипа.

Legacy manifests для baseline collector / ml-engine удалены. Основной runtime теперь поднимается локально из `.venv` и использует:

- `Tetragon gRPC` как источник runtime-телеметрии;
- `agent -> local inference -> macro` как основной processing path;
- `Kubernetes API` только для metadata enrichment на macro-side.

## In-Cluster Migration

Для миграции от `kubectl port-forward` добавлен шаблон:

- `incluster_runtime.yaml.tmpl`

Он рендерится скриптом:

- `scripts/deploy_incluster_runtime.py`

Шаблон поднимает:

- `local-model-service` как `Deployment`
- `macro-agent` как `Deployment`
- `dual-path-agent` как `DaemonSet` на worker-нодах

Образы для этой схемы собираются из:

- `deploy/docker/runtime.Dockerfile`
- `deploy/docker/agent.Dockerfile`

## Image Delivery

Для этого стенда основной способ доставки runtime-образов в кластер:

1. собрать образ локально на управляющем host;
2. опубликовать его в доступный для кластера registry, например `registry.example.local:5000`;
3. переключить `macro-agent` и `local-model-service` на registry-ref вида
   `registry.example.local:5000/thesis/prototype-runtime-python:<tag>`.

Эта схема предпочтительнее прямого импорта в `containerd`, потому что runtime-образ
получается большим, и путь `docker save -> kubectl cp -> ctr import` работает
существенно медленнее и хуже подходит для регулярных обновлений.

Прямой import через `scripts/load_image_to_nodes.py` оставлен как fallback:

- для небольших образов;
- для отладки;
- для окружений без локального registry.
