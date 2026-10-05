chrome.runtime.onInstalled.addListener(()=>{console.log("Panoptes Inspector inicializado com sucesso.")});chrome.sidePanel.setPanelBehavior({openPanelOnActionClick:!0}).catch(e=>console.error(e));
