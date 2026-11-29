<script lang="ts">
  import { onMount } from 'svelte';
  import { EditorView, basicSetup } from 'codemirror';
  import { EditorState, Compartment } from '@codemirror/state';
  import { json } from '@codemirror/lang-json';
  import { oneDark } from '@codemirror/theme-one-dark';
  let {
    value,
    readonly = false,
    label,
    onchange = (_: string) => {},
  }: {
    value: string;
    readonly?: boolean;
    label: string;
    onchange?: (value: string) => void;
  } = $props();
  let host: HTMLDivElement;
  let view: EditorView | undefined;
  const access = new Compartment();
  onMount(() => {
    view = new EditorView({
      parent: host,
      state: EditorState.create({
        doc: value,
        extensions: [
          basicSetup,
          json(),
          oneDark,
          access.of(EditorState.readOnly.of(readonly)),
          EditorView.contentAttributes.of({ 'aria-label': label }),
          EditorView.lineWrapping,
          EditorView.updateListener.of((update) => {
            if (update.docChanged) onchange(update.state.doc.toString());
          }),
          EditorView.theme({
            '&': { height: '100%', backgroundColor: '#111b27', fontSize: '14px' },
            '.cm-scroller': {
              overflow: 'auto',
              fontFamily: 'Azeret Mono, monospace',
              lineHeight: '1.75',
            },
            '.cm-gutters': {
              backgroundColor: '#111b27',
              color: '#71869e',
              borderRight: '1px solid #26394d',
            },
            '.cm-content': { padding: '18px 0' },
            '.cm-line': { padding: '0 18px' },
            '&.cm-focused': { outline: '2px solid #9edcf1', outlineOffset: '-2px' },
          }),
        ],
      }),
    });
    return () => view?.destroy();
  });
  $effect(() => {
    const next = value;
    if (view && next !== view.state.doc.toString())
      view.dispatch({ changes: { from: 0, to: view.state.doc.length, insert: next } });
  });
  $effect(() => {
    const state = readonly;
    if (view) view.dispatch({ effects: access.reconfigure(EditorState.readOnly.of(state)) });
  });
</script>

<div class="editor-host" bind:this={host}></div>
