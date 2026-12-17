import json
import unittest
from unittest.mock import patch
from streamlit.testing.v1 import AppTest
import app


class Reports(unittest.TestCase):
    def test_demo(self):
        with patch('socket.getaddrinfo', side_effect=AssertionError):
            counts = app.summary(app.demo_report())
        self.assertEqual((counts['internal_links'], counts['external_links']), (2, 1))

    def test_privacy(self):
        report = app.demo_report()
        report['url'] += '?token=secret'
        report['cookies'][0]['Name'] = 'secret'
        result = app.summary(report)
        self.assertTrue(all(type(x) in (bool, int) for x in result.values()))
        self.assertNotIn('secret', json.dumps(result))
        self.assertNotIn('light', json.dumps(report))

    def test_partial(self):
        self.assertTrue(app.summary(dict(app.demo_report(), truncated=True))['incomplete'])

    def test_csv(self):
        self.assertIn("'=1+1", app.csv_export([{'Text': '=1+1'}], ['Text']))

    def test_ui(self):
        ui = AppTest.from_file('app.py', default_timeout=15).run()
        next(b for b in ui.button if b.label == 'Try offline demo').click().run()
        self.assertFalse(ui.exception)
        ui.selectbox[0].select("External").run()
        self.assertFalse(ui.exception)
        table = next(d.value for d in ui.dataframe if "URL" in d.value.columns)
        self.assertEqual(table["Type"].tolist(), ["External"])
        next(b for b in ui.button if b.label == 'Clear current report').click().run()
        self.assertFalse(ui.metric)
        self.assertFalse(ui.exception)
