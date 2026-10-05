// Service Worker principal do Panoptes (Manifest V3)
chrome.runtime.onInstalled.addListener(() => {
  console.log('Panoptes Inspector inicializado com sucesso.');
});

// Configura o painel lateral para abrir ao clicar no ícone da extensão
chrome.sidePanel
  .setPanelBehavior({ openPanelOnActionClick: true })
  .catch((error: unknown) => console.error(error));