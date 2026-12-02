import { describe, expect, it } from 'vitest';
import { analyzePlaywrightReport } from '../../src/analyzer/analyze.js';
import {
  renderHtmlReport,
  serializeReportForHtmlScript,
} from '../../src/reporters/html-reporter.js';

describe('renderHtmlReport', () => {
  it('renders a self-contained light-theme interactive HTML report and escapes </script> XSS payloads', () => {
    const report = analyzePlaywrightReport(
      {
        suites: [
          {
            title: 'xss.spec.ts',
            file: 'xss.spec.ts',
            specs: [
              {
                id: 's1',
                title: '</script><script>alert(1)</script>',
                file: 'xss.spec.ts',
                line: 3,
                column: 1,
                tests: [
                  {
                    projectName: 'chromium',
                    expectedStatus: 'passed',
                    results: [
                      {
                        retry: 0,
                        status: 'failed',
                        duration: 25,
                        error: { message: 'Boom </script><img src=x onerror=alert(2)>' },
                      },
                      { retry: 1, status: 'passed', duration: 30 },
                    ],
                  },
                ],
              },
            ],
          },
        ],
      },
      { inputFileName: '</title><script>evil()</script>.json' },
    );

    const safeScriptJson = serializeReportForHtmlScript(report);
    expect(safeScriptJson).not.toContain('</script>');
    expect(safeScriptJson).toContain('\\u003c/script\\u003e');

    const html = renderHtmlReport(report, { liveMode: false });
    expect(html).toContain('<!DOCTYPE html>');
    expect(html).toContain('.chip-passed');
    expect(html).toContain('--bg-canvas: #f5f7fb');
    expect(html).toContain('window.__PW_FLAKE_LIVE__ = false;');
    expect(html).not.toContain('</title><script>evil()</script>');
    expect(html).toContain('&lt;/title&gt;&lt;script&gt;evil()&lt;/script&gt;.json');
    expect(html).not.toContain('<img src=x onerror=alert(2)>');

    const liveHtml = renderHtmlReport(report, { liveMode: true });
    expect(liveHtml).toContain('window.__PW_FLAKE_LIVE__ = true;');
  });
});
