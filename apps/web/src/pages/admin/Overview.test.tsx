import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { BackupNotice } from './Overview';

const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString();

describe('Backup notice (super admins, monitored installs)', () => {
  it('never backed up: danger, with how to set it up and the last error', () => {
    render(
      <BackupNotice
        s={{
          maxAgeHours: 26,
          lastSuccessAt: null,
          stale: true,
          lastRun: { finishedAt: hoursAgo(1), ok: false, error: 'DNB_BACKUP_AGE_RECIPIENTS is not set' },
        }}
      />,
    );
    expect(screen.getByText('No database backup has completed yet')).toBeInTheDocument();
    expect(screen.getByText('DNB_BACKUP_AGE_RECIPIENTS is not set')).toBeInTheDocument();
    expect(screen.getByText('docker compose run --rm backup keygen')).toBeInTheDocument();
  });

  it('stale: says how old the last good backup is', () => {
    render(
      <BackupNotice
        s={{
          maxAgeHours: 26,
          lastSuccessAt: hoursAgo(50),
          stale: true,
          lastRun: { finishedAt: hoursAgo(50), ok: true, error: null },
        }}
      />,
    );
    expect(screen.getByText(/The last successful database backup was/)).toBeInTheDocument();
    expect(screen.getByText('Backups are expected at least every 26 hours.')).toBeInTheDocument();
  });

  it('latest run failed but a recent backup exists: a warning with the error', () => {
    render(
      <BackupNotice
        s={{
          maxAgeHours: 26,
          lastSuccessAt: hoursAgo(20),
          stale: false,
          lastRun: { finishedAt: hoursAgo(1), ok: false, error: 'upload to bucket dnb failed' },
        }}
      />,
    );
    expect(screen.getByText('The latest database backup failed')).toBeInTheDocument();
    expect(screen.getByText('upload to bucket dnb failed')).toBeInTheDocument();
  });

  it('healthy: shows nothing', () => {
    const { container } = render(
      <BackupNotice
        s={{
          maxAgeHours: 26,
          lastSuccessAt: hoursAgo(2),
          stale: false,
          lastRun: { finishedAt: hoursAgo(2), ok: true, error: null },
        }}
      />,
    );
    expect(container).toBeEmptyDOMElement();
  });
});
