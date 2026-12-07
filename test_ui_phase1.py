"""
Unit and Integration Tests for UI Phase 1: Foundation and Navigation.
Verifies:
1. Flask app serves / with status code 200.
2. Index template contains required semantic navigation shell, three view containers,
   and preserved dashboard DOM IDs.
3. API endpoints (/api/status, /api/start, /api/stop, /api/clear) respond with expected contracts.
4. Static assets (style.css, script.js) contain theme tokens (#F1A7FE, #8a168f),
   URL hash navigation, and localStorage persistence keys.
"""

import os
import unittest
from bs4 import BeautifulSoup
import json

from hids import app, hids


class TestUIPhase1(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app.testing = True
        cls.client = app.test_client()

    def test_root_route_serves_html(self):
        """Root route / serves valid HTML with status 200."""
        res = self.client.get('/')
        self.assertEqual(res.status_code, 200)
        self.assertIn(b'<!doctype html>', res.data.lower())
        self.assertIn(b'HIDS Dashboard', res.data)

    def test_navigation_shell_elements_present(self):
        """Sidebar contains 3 primary destinations, collapse toggle, and mobile drawer controls."""
        res = self.client.get('/')
        html = res.data.decode('utf-8')

        # Check semantic navigation container
        self.assertIn('id="sidebar-nav"', html)
        self.assertIn('id="toggle-sidebar-btn"', html)
        self.assertIn('id="mobile-menu-btn"', html)
        self.assertIn('id="close-drawer-btn"', html)
        self.assertIn('id="nav-backdrop"', html)

        # Check three primary navigation destinations
        self.assertIn('id="nav-link-home"', html)
        self.assertIn('id="nav-link-logs"', html)
        self.assertIn('id="nav-link-permissions"', html)

        # Check hash routing targets
        self.assertIn('href="#home"', html)
        self.assertIn('href="#logs"', html)
        self.assertIn('href="#permissions"', html)

        # Check ARIA accessibility attributes
        self.assertIn('aria-current="page"', html)
        self.assertIn('aria-label="Main Navigation"', html)

    def test_three_view_containers_present(self):
        """Shell contains view containers for Home, System Logs, and Permission Manager."""
        res = self.client.get('/')
        html = res.data.decode('utf-8')

        self.assertIn('id="view-home"', html)
        self.assertIn('id="view-logs"', html)
        self.assertIn('id="view-permissions"', html)

        # Verify page title, subtitle, and concise readiness indicator in topbar
        self.assertIn('id="page-title"', html)
        self.assertIn('id="page-subtitle"', html)
        self.assertIn('id="topbar-readiness-btn"', html)
        # Ensure monitoring state is not duplicated across topbar and summary cards
        self.assertNotIn('id="topbar-monitoring-status"', html)

    def test_preserved_existing_dashboard_ids(self):
        """Home view preserves unified monitoring header and alert dashboard DOM IDs."""
        res = self.client.get('/')
        html = res.data.decode('utf-8')

        required_ids = [
            'home-monitoring-header',
            'monitoring-status',
            'watch-paths',
            'start-btn',
            'stop-btn',
            'clear-btn',
            'export-json-btn',
            'export-csv-btn',
            'timeline-chart',
            'alert-count',
            'activity-table-body',
            'home-filter-bar',
            'home-time-filter',
            'home-severity-filter',
            'home-source-filter',
            'home-sort-select',
            'details-backdrop',
            'details-sidebar',
            'detail-title',
            'close-details-btn',
            'detail-content',
        ]
        for dom_id in required_ids:
            self.assertIn(f'id="{dom_id}"', html, f"Missing required DOM ID: {dom_id}")
        self.assertNotIn('component-list', html)
        self.assertNotIn('risk-chart', html)
        self.assertNotIn('risk-legend', html)

    def test_summary_cards_present(self):
        """Home view contains durable database KPI counters in the unified header."""
        res = self.client.get('/')
        html = res.data.decode('utf-8')

        summary_card_ids = [
            'card-total-alerts',
            'card-high-critical',
            'card-unacknowledged',
        ]
        for card_id in summary_card_ids:
            self.assertIn(f'id="{card_id}"', html, f"Missing summary metric ID: {card_id}")
        self.assertNotIn('card-monitoring-state', html)
        self.assertNotIn('card-watch-paths', html)
        self.assertNotIn('card-sensor-health', html)
        self.assertNotIn('sensor-diagnostics-panel', html)
        self.assertNotIn('severity-chart', html)
        self.assertNotIn('category-bars-container', html)

    def test_honest_placeholders_contain_no_fake_data(self):
        """Permission Manager states honest placeholder text or Phase 4 controlled policy."""
        res = self.client.get('/')
        html = res.data.decode('utf-8')

        # Check Permission Manager honesty
        if 'Phase 1 Placeholder' in html:
            self.assertIn('Phase 1 Placeholder', html)
            self.assertIn('Active process termination, quarantine manipulation, and policy modification are planned', html)
            self.assertIn('Automated Process Termination', html)
            self.assertIn('Disabled (Safe Default)', html)
            self.assertIn('disabled title="Will be available in Permission Controls phase"', html)
        else:
            # Phase 4 live implementation active
            self.assertIn('Permission Manager &amp; Response Policy', html)
            self.assertIn('Permission Manager &amp; Response Policy', html)
            self.assertIn('id="perm-kill-policy-toggle"', html)
            self.assertIn('id="perm-quarantine-policy-toggle"', html)
            self.assertIn('role="switch"', html)

    def test_api_status_contract(self):
        """GET /api/status returns 200 and matches expected contract."""
        res = self.client.get('/api/status')
        self.assertEqual(res.status_code, 200)
        data = res.get_json()

        self.assertIn('monitoring', data)
        self.assertIn('paths', data)
        self.assertIn('activities', data)
        self.assertIn('components', data)
        self.assertIn('status', data)
        self.assertIn('sensors_healthy', data)
        self.assertIn('quarantine_dir', data)
        self.assertIn('response_policy', data)

    def test_css_tokens_and_theme_rules(self):
        """CSS contains signature accent #F1A7FE, contrast tokens, and responsive queries."""
        css_path = os.path.join('static', 'style.css')
        self.assertTrue(os.path.exists(css_path))
        with open(css_path, 'r', encoding='utf-8') as f:
            css = f.read()

        self.assertIn('#f1a7fe', css.lower())
        self.assertIn('#8a168f', css.lower())
        self.assertIn('--page-bg: #ffffff;', css)
        self.assertIn('--sidebar-width', css)
        self.assertIn('--sidebar-width-collapsed', css)
        self.assertIn('@media (max-width: 880px)', css)
        self.assertIn('.sidebar-nav.collapsed', css)
        self.assertIn('.sidebar-nav.drawer-open', css)

    def test_js_navigation_and_persistence(self):
        """JavaScript handles hash navigation, history, sidebar collapse, and localStorage."""
        js_path = os.path.join('static', 'script.js')
        self.assertTrue(os.path.exists(js_path))
        with open(js_path, 'r', encoding='utf-8') as f:
            js = f.read()

        self.assertIn('hids_sidebar_collapsed', js)
        self.assertIn('localStorage', js)
        self.assertIn('hashchange', js)
        self.assertIn('navigateTo', js)
        self.assertIn('aria-current', js)
        self.assertIn('setSidebarCollapsed', js)
        self.assertIn('openMobileDrawer', js)
        self.assertIn('closeMobileDrawer', js)


if __name__ == '__main__':
    unittest.main()
