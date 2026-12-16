"""Behavioral regressions for marketing, age sessions and release selection."""

from unittest.mock import patch
from html import unescape


from _support import ServerTestCase, main
from pf_server import product_catalog
from pf_server.guide_content import GUIDES, guide_path


class MarketingTests(ServerTestCase):
    def test_confirmation_reveals_pages_for_only_that_browser_and_can_be_cleared(self):
        for path in ('/porn_fetch', '/buy_license', '/buy_card'):
            self.assertIn(b'id="age-overlay"', self.client.get(path).data)
        response = self.client.post('/', data={'adult_confirmed': 'yes'}, headers={'Accept': 'application/json'})
        self.assertEqual(response.json, {'confirmed': True})
        cookie = response.headers['Set-Cookie']
        self.assertIn('Secure', cookie)
        self.assertIn('HttpOnly', cookie)
        self.assertNotIn('Expires=', cookie)
        for path in ('/porn_fetch', '/buy_license', '/buy_card'):
            page = self.client.get(path)
            self.assertNotIn(b'id="age-overlay"', page.data)
            self.assertIn('no-store', page.headers['Cache-Control'])
        self.assertIn(b'id="age-overlay"', main.app.test_client().get('/porn_fetch').data)
        neutral = self.client.get('/leave')
        self.assertNotIn(b'Porn Fetch', neutral.data)
        self.assertIn(b'id="age-overlay"', self.client.get('/porn_fetch').data)

    def test_confirmation_preserves_local_destination_without_open_redirect(self):
        for target, expected in [('/buy_license', '/buy_license'), ('/buy_success?session_id=demo', '/buy_success?session_id=demo'), ('https://example.com', '/'), ('//example.com/', '/')]:
            with self.subTest(target=target):
                response = self.client.post('/', data={'adult_confirmed': 'yes', 'next': target})
                self.assertEqual(response.status_code, 303)
                self.assertEqual(response.headers['Location'], expected)

    def test_bilingual_documents_are_complete_and_accessible_before_confirmation(self):
        for path in ('/impress', '/privacy_policy'):
            page = self.client.get(path)
            self.assertEqual(page.status_code, 200)
            self.assertNotIn(b'id="age-overlay"', page.data)
            self.assertLess(page.data.index(b'id="en"'), page.data.index(b'id="de"'))
            self.assertIn(b'href="#de"', page.data)
        self.assertEqual(self.client.get('/datenschutz').headers['Location'], '/privacy_policy#de')
        privacy = self.client.get('/privacy_policy').data
        self.assertIn(b'first-party session cookie', privacy)
        self.assertNotIn(b'uses <strong>no cookies</strong>', privacy)
        self.assertIn('Sitzungscookie'.encode(), privacy)

        terms = self.client.get('/terms')
        self.assertEqual(terms.status_code, 200)
        self.assertNotIn(b'id="age-overlay"', terms.data)
        self.assertIn(b'English is authoritative', terms.data)
        self.assertIn(b'id="en"', terms.data)
        self.assertIn(b'id="de"', terms.data)  # Old German links reach the language notice.
        self.assertEqual(terms.data.count(b'<h2>Terms</h2>'), 1)

    def test_homepage_lists_all_supported_providers_and_factual_controls(self):
        page = self.client.get('/').data
        for provider, guide in GUIDES.items():
            self.assertIn(f'<th scope="row"><a href="{guide_path(provider)}">{guide["name"]}</a></th>'.encode(), page)
        self.assertEqual(page.count(b'<th scope="row">'), len(product_catalog.WEBSITES))
        self.assertIn(b'not affiliated with', page)
        self.assertIn(f'Porn Fetch {product_catalog.WEBSITE_SUPPORT_VERSION}'.encode(), page)
        self.assertIn(b'Arch Linux', page)
        self.assertIn(b'preload="none"', page)
        self.assertIn(b'data-src="/static/media/porn-fetch-promo.mp4"', page)

    def test_public_download_catalog_and_guides_need_no_github(self):
        with patch('httpx.get', side_effect=AssertionError('No website network lookup')):
            page = self.client.get('/download')
            self.assertEqual(page.status_code, 200)
            self.assertIn(b'first website-hosted release', page.data)
            self.assertNotIn(b'id="age-overlay"', page.data)
            for platform in ('windows', 'linux', 'macos', 'android', 'ios', 'cli'):
                self.assertEqual(self.client.get('/download/' + platform).status_code, 200)
        self.assertIn(b'Official native GUI', self.client.get('/download/ios').data)

    def test_creators_and_new_android_platforms_are_visible(self):
        home = self.client.get('/').text
        self.assertIn('id="creators"', home)
        self.assertIn('the same five videos per subscription at up to 720p', home)
        self.assertIn('after the first successful full scan', home)
        self.assertIn('Android TV and Android Automotive OS', home)
        for prefix in ('', '/de', '/es', '/fr', '/nl', '/pt-br', '/hi', '/bn', '/zh-hans'):
            with self.subTest(locale=prefix or 'en'):
                android = self.client.get(prefix + '/download/android').text
                self.assertIn('Android TV', android)
                self.assertIn('Android Automotive OS', android)

    def test_media_range_requests_support_seekable_video(self):
        response = self.client.get('/static/media/porn-fetch-promo.mp4', headers={'Range': 'bytes=0-99'})
        self.assertEqual(response.status_code, 206)
        self.assertEqual(len(response.data), 100)
        self.assertEqual(response.mimetype, 'video/mp4')

    def test_source_android_gui_and_payment_choices_are_explicit(self):
        home = self.client.get('/').data
        self.assertIn(b'App source', home)
        self.assertIn(b'Install the Android app', home)
        self.assertIn(b'https://github.com/EchterAlsFake/Server', home)
        self.assertIn(b'Your video history stays local.', home)
        self.assertIn(b'aggregate website traffic counts', home)
        self.assertNotIn(b'No IP logs.', home)
        self.assertEqual(home.count(b'Download Free'), 3)
        self.assertIn(b'aria-label="Legal information"', home)
        options = self.client.get('/porn_fetch').data
        self.assertIn(b'No subscription or renewal payments', options)
        self.assertIn(b'One-time Shop purchase', options)
        self.assertNotIn(b'recurring membership until cancelled', options)
        self.assertIn(b'Test preview', options)
        self.assertNotIn(b'deleted at release', options)
        self.assertNotIn(b'service fee: 1%', options)
        self.assertRegex(options, rb'id="method-patreon"[^>]*checked')
        self.assertNotRegex(options, rb'id="method-crypto"[^>]*checked')

    def test_every_payment_method_can_be_selected_without_repeated_detail_panels(self):
        page = self.client.get('/porn_fetch').data
        for method in ('crypto', 'patreon'):
            self.assertNotIn(f'id="details-{method}"'.encode(), page)
            self.assertIn(f'id="method-{method}"'.encode(), page)
            self.assertNotRegex(page, f'id="method-{method}"[^>]*disabled'.encode())
        self.assertNotIn(b'id="method-card"', page)
        self.assertIn(b'350+', page)
        for brand in ('bitcoin', 'ethereum', 'solana', 'litecoin', 'nowpayments', 'patreon'):
            self.assertIn(f'/static/media/payments/{brand}.'.encode(), page)

    def test_external_preview_requires_explicit_confirmation(self):
        self.accept_checkout("patreon")
        page = self.client.get('/payment-preview/patreon')
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'Do not send money', page.data)
        self.assertEqual(self.client.post('/payment-preview/patreon', data={}).status_code, 400)
        accepted = self.client.post('/payment-preview/patreon', data={'confirm_no_payment': 'yes'})
        self.assertEqual(accepted.status_code, 200)
        self.assertIn(main.app.config['PATREON_SHOP_PRODUCT_URL'], unescape(accepted.text))
        card = self.client.post('/payment-preview/card', data={'confirm_no_payment': 'yes'})
        self.assertEqual(card.headers['Location'], '/buy_card')
        self.assertEqual(self.client.get('/payment-preview/unknown').status_code, 404)
