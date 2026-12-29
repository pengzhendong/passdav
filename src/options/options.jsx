import React from 'react';
import { createRoot } from 'react-dom/client';
import { MantineProvider, createTheme } from '@mantine/core';
import '@mantine/core/styles.css';
import './options.css';
import OptionsApp from './OptionsApp.jsx';

const theme = createTheme({
  primaryColor: 'passdav',
  primaryShade: 6,
  defaultRadius: 'md',
  fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
  headings: {
    fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif',
    fontWeight: '650',
  },
  colors: {
    passdav: [
      '#f0fdf4',
      '#dcfce7',
      '#bbf7d0',
      '#86efac',
      '#4ade80',
      '#22c55e',
      '#1f883d',
      '#166534',
      '#14532d',
      '#052e16',
    ],
  },
});

createRoot(document.getElementById('root')).render(
  <MantineProvider theme={theme} forceColorScheme="light">
    <OptionsApp />
  </MantineProvider>,
);
