# Kanso 2.2.2 · тестовая редакция

Патчи для проверки на Windows x64. Все изменения относятся к исходному коду. Старый EXE остаётся без изменений. Перед запуском прочитайте README_БЕЗОПАСНОСТЬ.txt и отчёт аудита в папке audit.

## Проверки

В отдельном окружении Python 3.12 выполните команды из отчёта. Штатные тесты использовали pydivert 4.0.1. Для сборки требуется PyInstaller.

    python -m unittest discover -s tests -v
    python -m PyInstaller --clean --noconfirm Kanso.spec

*made by Jez*
