import { Component, type ReactNode } from 'react';

/** Évite l'écran blanc. Le détail de l'erreur n'est jamais affiché. */
export default class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  state = { failed: false };
  static getDerivedStateFromError() { return { failed: true }; }
  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div role="alert">
        <h1>Une erreur est survenue</h1>
        <p>Cette page ne peut pas être affichée. Choisissez une autre page ou rechargez l’application.</p>
      </div>
    );
  }
}
