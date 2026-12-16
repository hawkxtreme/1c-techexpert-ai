"""The desktop library must rank the same useful first leads as the agent."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from portal_browser import local_chromium
from src.techexpert import knowledge, portal_library


EXAMPLES = [
    ('Как восстановить прошлый план запроса из Query Store', 'KB-MSSQL-QUERY-STORE'),
    ('Количество проведений и число записей журнала расходятся', 'PLAYBOOK-SLOW-DOCUMENT-POSTING'),
    ('На копии ERP вижу старые замеры, а событий проведения за день нет', 'PLAYBOOK-SLOW-DOCUMENT-POSTING'),
    ('Ожидание блокировки TLOCK', 'KB-TJ-TLOCK'),
    ('Взаимоблокировка TDEADLOCK', 'KB-TJ-TDEADLOCK'),
    ('После записи документа зависает форма', 'KB-CLIENT-REFRESH'),
    ('Долго висит после записи', 'KB-CLIENT-REFRESH'),
    ('после записи висит', 'KB-CLIENT-REFRESH'),
    ('при изменении заказа клиента пересчитывает несколько открытых списков', 'KB-CLIENT-REFRESH'),
    ('Проведение документа в ERP тормозит', 'PLAYBOOK-SLOW-DOCUMENT-POSTING'),
    ('заказ клиента 11 минут проведение', 'PLAYBOOK-SLOW-DOCUMENT-POSTING'),
    ('Завис после открытия динамического списка', 'PLAYBOOK-SLOW-FORM'),
    ('Обмен не загружает заказы', 'PLAYBOOK-EXCHANGE-TWO-BASES'),
    ('постгрес не показывает историю запросов', 'KB-PG-HISTORY'),
    ('Не обнаружена лицензия для использования программы', 'KB-1C-STARTUP-LICENSE'),
    ('Нет лицензии 1С при запуске файловой базы', 'KB-1C-STARTUP-LICENSE'),
    ('Обмен падает', 'PLAYBOOK-EXCHANGE-TWO-BASES'),
    ('Фоновое задание долго выполняется', 'PLAYBOOK-SLOW-JOB'),
    ('После обновления отчёт стал медленнее', 'PLAYBOOK-CHANGE-REGRESSION'),
    ('Журнал регистрации 1С', 'KB-JR-READINESS'),
    ('Как выбрать часть журнала регистрации по дате в общей папке 1Cv8Log', 'KB-JR-WINDOWS-SMB'),
    ('Как прочитать технологический журнал из общей папки Windows по UNC', 'KB-TJ-WINDOWS-SMB'),
]


class LibraryOrderTests(unittest.TestCase):
    def test_environment_filter_uses_one_metadata_source_and_survives_back(self):
        library = knowledge.load_library()
        def find(kind, dbms, version=None):
            def examples(card):
                return knowledge.recorded_environments(card) if kind == 'recorded_environment' else [card[kind]]

            def values(environment, field):
                item = environment.get(field, [])
                return item if isinstance(item, list) else [item]

            return sorted(card['id'] for card in library['cards'] if any(
                dbms in values(environment, 'dbms_engine')
                and (not version or version in values(environment, 'dbms_version'))
                for environment in examples(card)))

        expected = [find('applicability_constraints', 'sqlserver'),
                    find('applicability_constraints', 'sqlserver', '2019'),
                    find('recorded_environment', 'sqlserver', '2019'),
                    find('applicability_constraints', 'postgresql')]
        self.assertTrue(all(expected))
        self.assertNotEqual(expected[1], expected[2])
        probe = """
            const sets=__SETS__, checks=[];
            const ids=()=>Array.from(document.querySelectorAll('#results [data-card]'),el=>el.dataset.card).sort();
            const check=i=>checks.push(JSON.stringify(ids())===JSON.stringify(sets[i]));
            const select=(key,value)=>{
                const c=scopeControls.get(key);
                c.value=value;c.dispatchEvent(new Event('change',{bubbles:true}));
            };
            $("scopeToggle").click();
            select("dbms_engine","sqlserver");check(0);
            select("dbms_version","2019");check(1);
            checks.push(!Array.from(scopeControls.get("dbms_version").options).some(x=>x.value==="16.16"));
            document.querySelector('input[value="example"]').click();check(2);
            const address=location.hash;
            $("results").querySelector("[data-card]").click();
            $("back").click();check(2);
            checks.push(location.hash===address);
            updateFromLocation();check(2);
            checks.push(!$("scopeSummary").hidden && $("scopeSummary").textContent.includes("2019"));
            $("scopeReset").click();
            checks.push(!hasScope() && !location.hash.includes("dbms_") && $("count").hidden);
            $("scopeToggle").click();
            document.querySelector('input[value="rules"]').click();
            select("dbms_engine","postgresql");check(3);
            changeSearch("zzzz-no-such-topic",true);
            checks.push(!$("empty").hidden);
            $("reset").click();
            checks.push(!hasScope() && !$("results").hidden && !state.query);
            document.body.replaceChildren();
            document.body.setAttribute('data-checked', JSON.stringify(checks));
        """.replace('__SETS__', json.dumps(expected))
        checks = json.loads(self._browser_result(probe, 'data-checked'))
        self.assertEqual(checks, [True]*12)

    def test_database_filters_keep_the_engine_and_version_in_the_same_example(self):
        probe = """
            const id="CASE-CKTP-384-003";
            const seen=()=>Array.from(document.querySelectorAll('#results [data-card]')).some(el=>el.dataset.card===id);
            changeSearch(id,false);
            scopeKind="example";
            scopeValues={dbms_engine:"sqlserver",dbms_version:"17.4"};
            refreshScope();
            const checks=[!seen()];
            scopeValues={dbms_engine:"postgresql",dbms_version:"17.4"};
            refreshScope();
            checks.push(seen());
            $("results").querySelector('[data-card="'+id+'"]').click();
            const environments=[...document.querySelectorAll(".article-context dl")];
            checks.push(environments.length===2, environments.every(node=>node.getClientRects().length>0),
                environments[0].textContent.includes("Microsoft SQL Server"),
                environments[0].textContent.includes("2019"), environments[1].textContent.includes("PostgreSQL"),
                environments[1].textContent.includes("17.4"));
            $("back").click();
            checks.push(seen(), location.hash.includes("dbms_version=17.4"));
            document.body.replaceChildren();
            document.body.setAttribute("data-checked", JSON.stringify(checks));
        """
        self.assertEqual(json.loads(self._browser_result(probe, 'data-checked')), [True] * 10)

    def test_first_article_matches_the_desktop_and_agent_on_reported_phrases(self):
        questions = [q for q, _ in EXAMPLES]
        expected = [identifier for _, identifier in EXAMPLES]
        probe = """
            const lookups = __QUERIES__.map(query => {
                changeSearch(query, false);
                return document.querySelector('#results [data-card]')?.dataset.card;
            });
            document.body.replaceChildren();
            document.body.setAttribute('data-results', lookups.join(','));
        """.replace('__QUERIES__', json.dumps(questions))
        self.assertEqual(self._browser_result(probe, 'data-results').split(','), expected)
        for query, identifier in EXAMPLES:
            with self.subTest(query=query):
                self.assertEqual(knowledge.search(query, limit=1)['matches'][0]['id'], identifier)

    def test_partial_phrase_search_keeps_technical_anchors_and_reset_is_clean(self):
        cases = [
            ('Как получить файлы технологического журнала по SFTP?', 'KB-SFTP-JOURNAL'),
            ('Как оценить APDEX, если часть замеров завершилась ошибкой?', 'KB-APDEX'),
            ('Пользователь не видит расширение в текущем сеансе', 'KB-SESSION-EXTENSION-STATE'),
            ('Сотрудник утверждает, что регламентная задача стартует с опозданием', 'PLAYBOOK-SLOW-JOB'),
            ('После переноса базы на новый SQL Server перестал работать прежний логин', 'KB-DBOPS-MS-USER-SID'),
            ('По каждой строке документа в цикле выполняется запрос к базе', 'KB-1C-QUERY-BATCH'),
            ('Ожидание управляемой блокировки при проведении накладной', 'KB-1C-MANAGED-LOCK'),
            ('В чём разница по времени между Провести и Провести и закрыть', 'KB-KEY-POST-CLOSE'),
            ('Неизвестен часовой пояс журнала регистрации', 'KB-JR-READINESS'),
            ('Как восстановить прошлый план из Query PlanGuard77', None),
            ('В расчете не используется Query Store, пропал старый план', None),
            ('Запрос не в цикле, просто печать', None),
            ('Как получить файлы технологического журнала по SFTP ZQ404XYZ?', None),
            ('Сотрудник подскажите пожалуйста когда можно', None),
            ('не SFTP непредусмотренноеслово', None),
            ('KB-APDEX', 'KB-APDEX'),
        ]
        probe = """
            const lookups = __QUERIES__.map(([query,expected]) => {
                changeSearch(query, false);
                const hits = [...document.querySelectorAll('#results [data-card]')];
                if (!expected) return hits.length===0;
                if (query===expected) return hits[0]?.dataset.card===expected && $("basisNote").hidden;
                return hits.slice(0,5).some(row=>row.dataset.card===expected) && !$("basisNote").hidden;
            });
            reset();
            const clean = state.query==="" && $("basisNote").hidden;
            document.body.replaceChildren();
            document.body.setAttribute('data-checked', JSON.stringify([...lookups,clean]));
        """.replace('__QUERIES__', json.dumps(cases))
        checks = json.loads(self._browser_result(probe, 'data-checked'))
        self.assertEqual(checks, [True]*(len(cases)+1))

    def test_choose_an_explained_next_check_without_duplicates_or_interpreting_markup(self):
        probe = """
            const source = articleById.get("CASE-OBS-POSTING-PAUSE");
            const steps = source.technical_links;
            steps[0].basis += "<b>note</b>";
            openArticle(source.id);
            const menu = document.querySelector(".article-related");
            const checks = [!menu.open, menu.querySelector("summary").textContent === "Как выбрать следующую проверку"];
            menu.querySelector("summary").click();
            const rows = [...menu.querySelectorAll(".next-check")];
            checks.push(rows.length === steps.length, !menu.querySelector("b"));
            const allLinks = [...document.querySelectorAll("#sheet a[data-card]")].map(a=>a.dataset.card);
            checks.push(rows.every((row,i) => row.innerText.includes(steps[i].basis)
                && row.innerText.includes(steps[i].applicability) && row.innerText.includes("Черновик")
                && allLinks.filter(id=>id===steps[i].target).length===1));
            rows[0].querySelector("a").click();
            checks.push($("articleCode").textContent===steps[0].target,
                        document.activeElement.id==="articleTitle", $("sheet").scrollWidth <= $("sheet").clientWidth+1);
            document.body.replaceChildren();
            document.body.setAttribute("data-checked", JSON.stringify(checks));
        """
        self.assertEqual(json.loads(self._browser_result(probe, 'data-checked')), [True]*8)

    def test_explained_checks_keep_article_wording_and_have_one_accessible_target(self):
        probe = """
            const problems = [];
            let checks = 0;
            for (const card of articleById.values()) {
                const before = document.createElement("template");
                before.innerHTML = card.html;
                const {prose,linked} = articleBody(card);
                const after = document.createElement("template");
                after.innerHTML = prose;
                if (before.content.textContent !== after.content.textContent) problems.push("text");
                const menu = document.createElement("template");
                menu.innerHTML = relatedArticles(card,linked);
                const links = Array.from(after.content.querySelectorAll("a[data-card]"))
                    .concat(Array.from(menu.content.querySelectorAll("a[data-card]"))).map(a=>a.dataset.card);
                if (links.length!==new Set(links).size) problems.push(card.id);
                const steps = card.technical_links || [];
                const rows = [...menu.content.querySelectorAll(".next-check")];
                checks += steps.length;
                if (rows.length!==steps.length || rows.some((row,i)=>
                    row.querySelector("a").dataset.card!==encodeURIComponent(steps[i].target)
                    || !row.textContent.includes(steps[i].basis)
                    || !row.textContent.includes(steps[i].applicability))) problems.push(card.id);
            }
            document.body.replaceChildren();
            document.body.setAttribute("data-checked", [checks,problems.length].join(","));
        """
        count, errors = map(int, self._browser_result(probe, 'data-checked').split(','))
        self.assertGreaterEqual(count, 23)
        self.assertEqual(errors, 0)

    def test_diagnostic_page_types_and_explicit_grounds_for_all_dependencies(self):
        cards = knowledge.load_library()['cards']
        self.assertLessEqual({'tj_event', 'dbms_metric', 'key_operation', 'symptom', 'mechanism',
                              'check', 'method', 'case', 'product_version'}, {c['type'] for c in cards})
        for card in cards:
            linked = {edge['target'] for edge in card.get('technical_links', []) if edge['kind'] == 'requires'}
            self.assertEqual(set(card['depends_on']), linked, card['id'])
        result = knowledge.search('waiting_tasks', card_type='dbms_metric', environment={
            'database_mode':'server', 'dbms_engine':'sqlserver', 'dbms_version':'16.0.1000.6'})
        metric = result['matches'][0]
        self.assertEqual(metric['id'], 'KB-SQL-WAITERS')
        self.assertTrue(metric['hypothesis_only'])
        self.assertFalse(metric['diagnosis_for_current_case_established'])
        self.assertEqual(metric['applicability_check']['status'], 'matches_reported_environment')
        self.assertFalse(knowledge.search('waiting_tasks', card_type='dbms_metric',
                                          environment={'dbms_engine':'postgresql'})['matches'])

    def _browser_result(self, probe, attribute):
        chrome = local_chromium()
        if not chrome:
            self.skipTest('Chromium is required to exercise the employee library')
        library = portal_library.Library(None)
        view = library.open()
        document = library.page(view['url']).decode('utf-8')
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/'library.html'
            before, after = document.rsplit('</script>', 1)
            path.write_text(before + probe + '</script>' + after, encoding='utf-8')
            output = subprocess.run(
                [chrome, '--headless', '--disable-gpu', '--disable-background-networking', '--no-first-run',
                 '--no-default-browser-check', '--disable-extensions', '--window-size=1366,768',
                 f'--user-data-dir={Path(temp)/"browser"}', '--dump-dom', path.as_uri()],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60, check=True)
            data = output.stdout.decode('utf-8')
            mark = attribute + '="'
            self.assertIn(mark, data[-3000:], 'Missing browser result')
            return data.rsplit(mark, 1)[-1].split('"',1)[0]
