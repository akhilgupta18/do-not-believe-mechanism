import { Component, type ReactNode } from 'react';
import { AlertTriangle } from 'lucide-react';
import { Button, EmptyState } from './ui';

/** A page that fails to load (after an upgrade its file has another name) or to draw shows this, not a blank window. */
export class ErrorBoundary extends Component<{ where: string; children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() {
    return { failed: true };
  }
  componentDidUpdate(prev: { where: string }) {
    if (this.state.failed && prev.where !== this.props.where) this.setState({ failed: false });
  }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="flex min-h-screen items-center justify-center p-4" role="alert">
        <div className="card w-full max-w-md">
          <EmptyState
            icon={<AlertTriangle className="h-6 w-6" />}
            title="This page could not be shown"
            description="Do Not Believe may have been updated while this page was open. Reload it; if that does not help, tell your administrator what you were doing."
            action={
              <div className="flex gap-2">
                <Button onClick={() => window.location.reload()}>Reload</Button>
                <Button variant="secondary" onClick={() => window.location.assign('/')}>
                  Go home
                </Button>
              </div>
            }
          />
        </div>
      </div>
    );
  }
}
