[English](README.md) | Русский

# patch-shell32-watermark

Утилита на Rust (Windows x64), которая убирает водяной знак тестового режима
(«Тестовый режим / Windows 11 Pro / Build ...») до перезапуска `explorer.exe`.

Патчится не `explorer.exe` и не `shell32.dll` на диске, а память процесса
`explorer.exe`: ставится inline-хук на `ntdll!NtQuerySystemInformation`.

## Скриншоты

Штатный watermark тестового режима (правый нижний угол, время без даты и без папок):

![Штатный водяной знак тестового режима](img/01-default-watermark.png)

Все три строки скрыты через ntdll-хук:

![Watermark скрыт](img/02-hidden-watermark.png)

Первая строка заменена через `--text "PlainText :D"` (имя продукта и билд не тронуты):

![Кастомный текст Test Mode](img/03-custom-text.png)

## Структура проекта

```text
src/
├── main.rs      // CLI и верхнеуровневый сценарий
├── winapi.rs    // FFI-типы, константы, extern "system", last_error/wide/hex
├── process.rs   // Target, PID, базы модулей, память, потоки
├── filter.rs    // генерация asm-фильтра/jump, распознавание stub-ов, unit-тесты
└── patch.rs     // поиск watermark-вызова, apply, undo, перерисовка рабочего стола
```

## Как это работает

`shell32!CDesktopWatermark::s_IsTestSigningEnabled` вызывает
`NtQuerySystemInformation(SystemCodeIntegrityInformation = 103)` и проверяет
биты `TESTSIGN (0x2)` и `DEBUGMODE (0x80)` в `CodeIntegrityOptions`.

1. PID процесса получается через `GetShellWindow()` +
   `GetWindowThreadProcessId()` (fallback: `FindWindowW("Progman", NULL)` и
   `FindWindowW("Shell_TrayWnd", ...)`). `GetShellWindow()` возвращает окно
   рабочего стола shell, поэтому при нескольких `explorer.exe` (окна папок)
   выбирается именно процесс-владелец рабочего стола. Toolhelp32 для PID не
   используется; путь к образу цели печатается для проверки.
2. Базы `ntdll.dll` и `shell32.dll` не сканируются в целевом процессе:
   системные DLL — это разделяемые image sections, и их ASLR-база выбирается
   один раз на загрузку ОС, поэтому она одинакова во всех процессах.
   `shell32.dll` при необходимости загружается локально (`LoadLibraryW`), и
   локальный `HMODULE` используется как база в explorer.
3. Находится `ntdll!NtQuerySystemInformation`, из его stub-а читается номер
   syscall (`0x36` для 26100) и адрес возврата вызова из
   `shell32!CDesktopWatermark::s_IsTestSigningEnabled`
   (`shell32 + 0x102783` для 26100.9949).
4. Потоки explorer перечисляются через Toolhelp32 snapshot и приостанавливаются
   через `SuspendThread` / возобновляются через `ResumeThread`.
5. В explorer выделяется исполняемая страница и туда пишется 49-байтный фильтр:
   - выполняет оригинальный `syscall`;
   - если класс равен `103`, а адрес возврата совпадает с вызовом из
     `s_IsTestSigningEnabled`, очищает биты `0x2` и `0x80` в
     `CodeIntegrityOptions`;
   - для всех остальных вызовов возвращает результат без изменений.
6. Патчится вход `NtQuerySystemInformation` на `mov rax, filter; jmp rax`.
7. Сбрасывается кэш инструкций и провоцируется перерисовка рабочего стола
   (`RedrawWindow` + переприменение текущих обоев).

Перезапуск `explorer.exe` (или перезагрузка) возвращает оригинальный код.

## Зачем нужен syscall ID

`ntdll!NtQuerySystemInformation` — это не обычная функция, которая сама
реализует запрос. Это тонкая обёртка (syscall stub), которая переключает
процессор в ядро:

```asm
mov r10, rcx          ; первый аргумент по соглашению syscall
mov eax, 0x36         ; номер системного вызова NtQuerySystemInformation
syscall               ; вход в ядро
ret                   ; возврат в user mode
```

Ядро определяет, какую функцию вызвать, по номеру в `EAX`. Номер syscall
зависит от версии Windows и не является частью стабильного ABI. Поэтому при
построении фильтра нужно взять именно тот номер, который прописан в stub-е
целевой `ntdll.dll` (в этой сборке `0x36`). Иначе фильтр выполнил бы не тот
системный вызов и вернул бы мусор/упал.

## Что делает сгенерированный asm-фильтр

Фильтр получает управление вместо начала `NtQuerySystemInformation`, когда
вызывающий код сделал `call [IAT]`:

```asm
push rcx                 ; сохранить SystemInformationClass
push rdx                 ; сохранить указатель на выходной буфер
mov r10, rcx             ; подготовить первый аргумент для syscall
mov eax, 0x36            ; номер syscall NtQuerySystemInformation
syscall                  ; обычный вызов ядра, результат (NTSTATUS) в RAX
pop rdx                  ; восстановить буфер
pop r10                  ; R10 = исходный класс информации

test eax, eax            ; NTSTATUS < 0?
js done                  ; ошибка — ничего не меняем

cmp r10d, 103            ; SystemCodeIntegrityInformation?
jne done                 ; другой класс — вернуть как есть

mov r11, <return_addr>   ; ожидаемый адрес возврата shell32+0x102783
cmp qword ptr [rsp], r11 ; вызов из s_IsTestSigningEnabled?
jne done                 ; другой вызывающий — не вмешиваться

and dword ptr [rdx+4], 0xFFFFFF7D ; очистить биты TESTSIGN(0x2) и DEBUGMODE(0x80)
done:
ret                      ; вернуться в вызывающий код
```

Ключевые моменты:

- `syscall` портит `rcx`, `r11` и `rax`, поэтому аргументы `rcx`/`rdx`
  сохраняются на стеке и восстанавливаются;
- `[rsp]` в фильтре — это адрес возврата из `call qword ptr [shell32 IAT]`,
  то есть `shell32 + 0x102783`;
- фильтр не подменяет результат для других вызовов `NtQuerySystemInformation`
  в explorer: только для запроса класса `103` из конкретной функции watermark;
- исходный stub `NtQuerySystemInformation` затирается на
  `mov rax, <filter>; jmp rax`, поэтому фильтр сам выполняет `syscall` и не
  нуждается в оригинальном прологе.

## Сборка

```powershell
cd PatchShell32DLL
cargo build --release
```

Бинарник: `target\release\patch-shell32-watermark.exe`.

## Использование

```powershell
# Проверить адреса/байты, ничего не записывать
.\target\release\patch-shell32-watermark.exe --dry-run

# Применить патч к explorer, владеющему рабочим столом
.\target\release\patch-shell32-watermark.exe

# Применить к конкретному PID
.\target\release\patch-shell32-watermark.exe --pid 1234

# Не провоцировать перерисовку (например, если обои — Spotlight/видео)
.\target\release\patch-shell32-watermark.exe --no-refresh

# Отменить патч и вернуть оригинальный stub ntdll / shell32 s_GetTestModeString
.\target\release\patch-shell32-watermark.exe --undo

# Проверить отмену без записи в память
.\target\release\patch-shell32-watermark.exe --undo --dry-run

# Оставить watermark, но заменить "Тестовый режим" своим текстом (до 118 UTF-16 code units)
.\target\release\patch-shell32-watermark.exe --text "Custom Test Mode"
```

`--text` не ставит хук на ntdll. Вместо этого перезаписывается
`shell32!CDesktopWatermark::s_GetTestModeString` (RVA `0x67088`, 267 байт на
26100.9949) небольшим stub-ом со встроенной UTF-16LE строкой. Строки с именем
продукта и билдом не меняются. Максимальная длина текста —
`(267 - 28) / 2 - 1 = 118` UTF-16 code units (обычные ASCII-символы считаются
за одну единицу).

Функция ищется устойчивее с помощью декодера `iced-x86`: сначала семантически
проверяется известный RVA; если проверка не прошла, перечисляются все
диапазоны функций из `.pdata` локального модуля, каждая функция декодируется,
и выбирается та, которая ссылается на строковый ресурс ID `0x8140`
(`mov ..., 0x8140`) и вызывает `LoadStringW` через IAT shell32. Размер функции
для stub-а и отката берётся из `.pdata`, а не из константы. Для проверки
семантического fallback даже при валидном известном RVA можно задать
`PATCH_SHELL32_FORCE_SCAN=1`.

Stub `NtQuerySystemInformation` тоже разбирается через `iced-x86`: номер
syscall берётся из декодированной инструкции `mov eax, imm32` перед
`syscall`, а не по фиксированному смещению.

`--undo` находит любой из патчей (хук ntdll, stub кастомного текста или оба):
приостанавливает потоки, восстанавливает оригинальные байты из локальных
`ntdll.dll`/`shell32.dll`, сбрасывает кэш инструкций, возобновляет потоки и
сразу перерисовывает рабочий стол. Для хука ntdll затем ждёт 5 секунд (чтобы
поток, приостановленный внутри фильтра, успел завершить `syscall` и выйти из
фильтра) и освобождает страницу фильтра через `VirtualFreeEx`.

После применения `--dry-run` на уже пропатченном explorer сообщит, что патч уже
установлен; `--undo --dry-run` покажет, что будет восстановлено.

## Ограничения

- Только Windows x64.
- Смещения и сигнатура проверяются для `shell32.dll` 10.0.26100.9949; для
  другой версии есть fallback-поиск по сигнатуре функции, но гарантии для
  будущих сборок нет.
- Если explorer защищён политикой/EDR или в процессе нельзя выделить
  исполняемую память (ACG/CIG), утилита вернёт ошибку.
- Патч действует только до перезапуска `explorer.exe`.
- Утилита не меняет другие watermark (например, «Активация Windows»).
- Разработано с использованием AI-ассистента и протестировано на Windows 11 26100.9949 x64.
