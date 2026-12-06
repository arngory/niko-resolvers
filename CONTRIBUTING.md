# Как вносить изменения

In English, briefly: a server goes in as an entry with a source (an operator's page or a first-hand report), never
an address a scanner found; results go in as the `.jsonl` and `.md` that `nrcheck check` wrote, after you have read
them and made sure no address of yours is in them. One pull request per change. Details below, and in
[README.md](README.md).

**Releases and outside contributions** ([docs/RELEASES.md](docs/RELEASES.md) §5): a new resolver from a contributor
enters with `access: unknown`. It gets into a signed release only after an OK measurement (a dnsprobe small probe
that came back, or a tunnel session that worked) from a vantage point the project runs, or from two registered
vantage points with different contributors and different ASes; then a maintainer may make it `public`. Vantage
points are registered in `data/vantages.yaml` by the owner only, each in a pull request of its own, with the GitHub
account (by its numeric id) that alone may then submit under that label (CI checks the pull request's author), and
the day it was registered: only later measurements count; a measurement under an
unregistered label is welcome as information but does not count. A measurement brings only its vantage's kind, country, AS and date into a release, never your address.
Tunnel sessions go in `measurements/<cc>/<date>-<label>.tunnel.yaml` ([measurements/README.md](measurements/README.md)),
at most 50 queries a second and 15 minutes each. CI validates entries and measurements alike. The threshold keeps a
logging or poisoning resolver from getting in on its own word; the client's per-network dnsprobe-v1 check is the
second line.

Коротко: короткая ветка от `main` → pull request → зелёные проверки → слияние (squash).

## Ветки и pull request

- `main` защищён (когда владелец включит правило): в него попадают только через pull request с зелёными проверками из
  `checks.yml` («Commit messages», «Secrets», «Go and lists»); без force-push и удаления.
- Задача — своя короткая ветка от свежего `main`: `<область>/<кратко>`, например `ru/add-t2-resolver`,
  `measurements/ru-mts-msk`, `nrcheck/doq`. После слияния ветка удаляется.
- Слияние — **squash**: заголовок и описание pull request становятся сообщением коммита в `main`. GitHub дописывает
  к заголовку « (#N)» — в окне слияния замените его на « (arngory/niko-resolvers#N)».
- Шаблон описания — `.github/pull_request_template.md`: что и зачем, как проверено, что меняется для другой стороны.
- Pull request, который меняет `.github/workflows/`, меняет и свои проверки; такой pull request другого участника
  сливает владелец.

## Сообщения коммитов

```
<что изменилось, по-английски, в настоящем времени, до 72 символов>

<зачем и как, строки до ~110 символов>
```

- **Без голых `#N`**: полная форма `arngory/<репозиторий>#N` или «задача N». Проверяет «Commit messages»
  (`.github/scripts/bare-refs.py`).
- Без трейлеров `Co-Authored-By`: кто писал коммит, видно по его автору.

## Секреты и данные

- Ключи, пароли, токены и адреса своих узлов в репозиторий не попадают никогда. «Secrets» прогоняет gitleaks по
  коммитам. Ложное срабатывание — в allowlist `.gitleaks.toml` отдельным pull request.
- Адреса в тестах и примерах — только документационные: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
  `2001:db8::/32`, домены `*.example`, `*.test`.
- Всё, что берётся из другого репозитория или сервиса, закреплено точной версией: модуль Go — версией в `go.mod`,
  действие GitHub — SHA коммита.

## Добавить сервер

1. Найдите источник. Подходит:
   - страница самого оператора с адресом (`operator-doc`);
   - отчёт из первых рук: человек пишет, что сам проверил этот резолвер, с датой (`first-hand`);
   - пересказ или старый список (`secondhand`) — только вместе с одним из первых двух или с пометкой
     `access: unknown`.

   **Не подходит адрес, найденный сканером** (Shodan, Censys, wirewiki, public-dns.info, списки «рабочих
   резолверов»): открытый резолвер, найденный сканированием, — часто чужой роутер или чужая машина, туннель через него
   использует чужое устройство без согласия владельца. Такие адреса — только в черновики, по правилам ниже.
2. Добавьте запись в `countries/<cc>/resolvers.yaml` (или в `global/resolvers.yaml` для международного сервиса), с `tier`:
   `isp`, `national` или `global` (последний — только в `global/`).
   Формат — в [README](README.ru.md#запись). `asn` — по DB-IP IP to ASN Lite (`nrcheck` не ходит в сеть за ASN;
   скачайте базу сами, см. README «Базы ASN»).
3. `go run ./cmd/nrcheck validate` должен сказать `ok`.
4. Откройте pull request: в описании — откуда адрес и почему ему можно верить.

Резолвер оператора для его абонентов (бизнес-таблица МТС, частные адреса мобильной сети) — с `access: customers`.
Фильтрующий сервис — с правильным `filtering`; сервис, который подменяет ответы (`rewrites`), обычно туннелю не
подходит, его лучше указать в `excluded` с причиной.

### Черновики

`countries/<cc>/draft-scanned.yaml` — адреса из списков сканеров, отдельно и с `status: draft`. Правила (их проверяет
`nrcheck validate`):

- только если условия списка сканера разрешают копирование (условия wirewiki — не разрешают);
- источник — `type: scanner`, имя и URL списка, день, когда адрес в нём был виден;
- у каждого адреса `class` — `isp-resolver`, `isp-infra`, `business`, `hosting`, `subscriber` или `unknown` — и `evidence`:
  список `{source, field, value, date}` из открытых реестров (RIPE DB, APNIC, PTR по ipinfo, PeeringDB), текст
  реестра — как он есть. Без свидетельства класс — `unknown`;
- **`cpe` не перечисляется никогда**: линия одного физического лица, доказанная; валидатор отвергает его в черновике.
  Свидетельство пула или линии абонента (PTR из пула `pppoe`/`dsl`/`dhcp`/`dynamic`/`broadband`/..., inetnum частного
  лица), но не чья она, — класс `subscriber`, он перечисляется; черновик с таким свидетельством и другим классом
  (кроме `isp-resolver`/`isp-infra` с PTR и `business` с `legal`/`business`/`b2b`/`corporate`) отвергается. Юридическое
  лицо и ИП — не физическое лицо (`business`); нет свидетельства — `unknown`. Имя человека не пишется никогда: `registry: assigned to a private person`;
- вид AS в `data/as-kinds.yaml` — только подсказка и адрес не отбрасывает; AS, которой там нет, не помеха;
- **никогда** — адреса государственных органов (`state: true`).

Черновик переходит в `resolvers.yaml` только с документом оператора или после замеров из нескольких мест, которые
показывают, что это стабильный сервис для публики.

## Прислать результаты

1. Соберите `nrcheck` (Go 1.27.4): `go build -o nrcheck ./cmd/nrcheck`.
2. Запустите проверку из своей сети, указав её вид и метку:

   ```sh
   ./nrcheck check -country ru -vantage-kind mobile -vantage-label t2-spb -vantage-operator T2
   ```

   - резолвер своей сети (из настроек телефона или роутера) — через `-addr`;
   - своя зона туннеля — через `-zone`, ключ пробы — через `-probe-key-file` (только файлом);
   - не ускоряйте темп и не запускайте несколько прогонов одновременно: резолверы и их операторы видят нагрузку;
   - если сеть — государственная или вы не уверены, что вам можно так проверять, не запускайте.
3. **Прочитайте оба файла**, `measurements/<cc>/<дата>-<метка>.jsonl` и `.md`, прежде чем отправлять. В них не должно
   быть вашего адреса, вашей подсети, вашей зоны и вашего ключа. `nrcheck` их не пишет, но выход вашего собственного
   резолвера (на роутере) — это ваш адрес: в конце прогона `nrcheck` печатает записанные выходы; если один из них ваш,
   повторите с `-exit asn`.
4. `go run ./cmd/nrcheck validate` должен сказать `ok`. Файлы руками не правьте: `validate` сверяет `.md` с тем, что
   пишет `nrcheck summarize`.
5. Откройте pull request с обоими файлами. В описании — что за сеть (своими словами, без адресов) и что вы видели
   помимо файла (например, скорость туннеля через тот же резолвер).

Метка (`-vantage-label`) — несколько слов латиницей через дефис, без имени и адреса: `mts-msk`, `t2-spb`,
`hetzner-fsn`.
