# Первоначальная активация автоматического запуска

Код, примеры и тесты загружены. Отчёты и графики ещё не создавались при подготовке репозитория. Подключение GitHub возвратило HTTP 403 при записи `.github/workflows/monitor.yml`; точную причину ответ не указал. Для подобных записей могут требоваться отдельные права управления workflows. Чтобы не расширять доступ, перенесите уже подготовленный файл вручную через интерфейс GitHub.

1. Откройте `monitor-workflow.yml` в корне репозитория и нажмите карандаш (Edit this file).
2. В поле имени файла замените `monitor-workflow.yml` на `.github/workflows/monitor.yml`. Содержимое не меняйте. Сохраните через Commit changes в `main`.
3. Убедитесь, что секрет называется точно `VIRUSTOTAL_API_KEY`, с подчёркиваниями, не `VIRUSTOTAL API KEY`. GitHub не допускает пробелы в именах Actions secrets; значение секрета никому отправлять не нужно.
4. Откройте Actions → Generate threat reports. После переноса workflow должен запуститься по push. Если нет, выберите Run workflow → main → Run workflow.
5. Дождитесь завершения. При успехе в репозитории появятся `results/report.json`, `results/report.csv`, `results/notifications.json`, `results/threats.png` и папка `results_demo`.
6. Если шаг записи результатов сообщает 403, откройте Settings → Actions → General → Workflow permissions, выберите Read and write permissions, сохраните и перезапустите workflow. Защита ветки или правила организации также могут запрещать запись.
7. При ошибке VirusTotal проверьте наличие ключа, квоту и `results/report.json`. Не сдавайте `status: partial` как успешный сбор обоих источников. Demo-результаты не подменяют live-запуск.

До успешного запуска нельзя утверждать, что тесты прошли или PNG создан. Ссылка для сдачи после проверки: https://github.com/KeeperIT6/HomeWork . Проверьте доступ преподавателя отдельно.
