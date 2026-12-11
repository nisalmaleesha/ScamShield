/**
 * ScamShield – Options Console Controller
 * Project Reference: HCL_IT_CYBR_2045
 * * Synchronizes administrative rule configurations between the UI forms
 * and the extension storage schema keys accessed by background handlers.
 */

document.addEventListener('DOMContentLoaded', () => {
  const endpointInput = document.getElementById('endpoint-input');
  const blacklistInput = document.getElementById('blacklist-input');
  const saveButton = document.getElementById('save-admin-btn');
  const statusDisplay = document.getElementById('status-display');

  // 1. Initial configuration loader pipeline
  chrome.storage.sync.get(['scamshield_config', 'scamshield_blacklist'], (result) => {
    // Populate the API configuration path fallback map entry tracking
    if (result.scamshield_config && result.scamshield_config.apiEndpoint) {
      endpointInput.value = result.scamshield_config.apiEndpoint;
    } else {
      endpointInput.value = "http://localhost:5000/check"; // Default hardcoded baseline
    }

    // Convert stored data arrays back to user-facing strings
    if (result.scamshield_blacklist && Array.isArray(result.scamshield_blacklist)) {
      blacklistInput.value = result.scamshield_blacklist.join(', ');
    } else {
      // Pull down original baseline if configurations were never structurally saved
      blacklistInput.value = "paypa1-security.com, secure-bank-update.com, account-verify-now.net";
    }
  });

  // 2. Data verification and storage write event listeners
  saveButton.addEventListener('click', () => {
    const rawUrl = endpointInput.value.trim();
    const rawDomains = blacklistInput.value.trim();

    // Minor structural validation check to prevent breaking pipeline processing configurations
    if (rawUrl.length === 0) {
      statusDisplay.style.color = '#f87171';
      statusDisplay.textContent = '❌ API server endpoint configuration path cannot be empty.';
      return;
    }

    // Process comma-separated entry targets safely into clean string objects array pools
    const domainArray = rawDomains.split(',')
                                  .map(domain => domain.trim().toLowerCase())
                                  .filter(domain => domain.length > 0);

    // Pull current structural options down first to maintain adjacent dashboard boolean configurations
    chrome.storage.sync.get(['scamshield_config'], (currentData) => {
      const workingConfig = currentData.scamshield_config || {
        useLocalHeuristics: true,
        useRemoteApi: true,
        dashboardEnabled: true,
        educationEnabled: true,
        apiTimeout: 3000,
        adminPasswordHash: "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
      };

      // Assign verified input fields to the options storage config tree structure
      workingConfig.apiEndpoint = rawUrl;

      // Commit fields back up to browser storage synchronously
      chrome.storage.sync.set({
        'scamshield_config': workingConfig,
        'scamshield_blacklist': domainArray
      }, () => {
        // Provide visual completion state validation loops to operations engineer
        statusDisplay.style.color = '#34d399';
        statusDisplay.textContent = '✅ Engine configurations committed successfully!';
        
        // Suppress notification target indicator block safely after brief timeout
        setTimeout(() => {
          statusDisplay.textContent = '';
        }, 3000);
      });
    });
  });
});