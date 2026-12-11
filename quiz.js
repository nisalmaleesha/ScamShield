/**
 * ScamShield – JIT Quiz Controller
 * Loads the scam data saved by content.js, runs the MCQ quiz,
 * tracks answers, and shows a scored results page.
 */

let quizQuestions = [];   // Array of { question, options, correctIndex, explanation, flag, icon, title }
let currentIndex = 0;
let userAnswers = [];     // Array of selected option indices
let quizDomain = "";

// ─────────────────────────────────────────────
//  LOAD QUIZ DATA FROM CHROME STORAGE
// ─────────────────────────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  chrome.storage.local.get(["scamshield_quiz_data"], (res) => {
    const data = res.scamshield_quiz_data;

    if (!data || !data.educationCards || data.educationCards.length === 0) {
      // No quiz data — go straight to Google
      window.location.href = "https://www.google.com";
      return;
    }

    quizDomain = data.domain || "Unknown Site";

    // Build question list from education cards that have MCQ data
    quizQuestions = data.educationCards
      .filter(card => card.mcq)
      .map(card => ({
        icon: card.icon,
        title: card.title,
        flag: card.flag,
        question: card.mcq.question,
        options: card.mcq.options,
        correctIndex: card.mcq.correctIndex,
        explanation: card.mcq.explanation
      }));

    if (quizQuestions.length === 0) {
      window.location.href = "https://www.google.com";
      return;
    }

    // Render intro screen
    document.getElementById("qs-domain-label").textContent =
      `ScamShield blocked: ${quizDomain}`;

    // Render Threat Severity Rating & Breakdown
    const riskScore = data.riskScore ?? 0;
    const badgeEl = document.getElementById("qs-threat-score-badge");
    if (badgeEl) {
      badgeEl.textContent = `Risk Score: ${riskScore}/100`;
      badgeEl.style.color = riskScore >= 40 ? "#EF4444" : (riskScore >= 20 ? "#F59E0B" : "#10B981");
      badgeEl.style.background = riskScore >= 40 ? "rgba(239,68,68,0.2)" : (riskScore >= 20 ? "rgba(245,158,11,0.2)" : "rgba(16,185,129,0.2)");
    }

    const threatDetailsList = document.getElementById("qs-threat-details-list");
    if (threatDetailsList) {
      const locations = (data.detectedLocations && data.detectedLocations.length > 0)
        ? data.detectedLocations
        : (data.flags || []).map(f => ({ part: "Triggered Flag", detail: f }));

      if (locations.length > 0) {
        threatDetailsList.innerHTML = `
          <div style="font-weight:600; color:#E5E7EB; margin-bottom:6px;">Detected Suspicious Elements:</div>
          ${locations.map(loc => `
            <div style="display:flex; justify-content:space-between; padding:5px 8px; background:rgba(255,255,255,0.04); border-radius:5px; margin-bottom:4px;">
              <span style="color:#9CA3AF;">${loc.part}:</span>
              <span style="color:#E5E7EB; font-weight:500;">${loc.detail}</span>
            </div>
          `).join("")}
        `;
      } else {
        threatDetailsList.innerHTML = `<p style="color:#9CA3AF;">Insecure connection / heuristic threat detected.</p>`;
      }
    }

    // Render threat tags on intro
    const tagsEl = document.getElementById("qs-threat-tags");
    tagsEl.innerHTML = quizQuestions.map(q =>
      `<span class="qs-tag">${q.icon} ${q.title}</span>`
    ).join("");

    // Wire buttons
    document.getElementById("qs-start-btn").addEventListener("click", startQuiz);
    document.getElementById("qs-skip-btn").addEventListener("click", () => {
      window.location.href = "https://www.google.com";
    });
    document.getElementById("qs-finish-btn").addEventListener("click", () => {
      window.location.href = "https://www.google.com";
    });
  });
});

// ─────────────────────────────────────────────
//  START QUIZ
// ─────────────────────────────────────────────
function startQuiz() {
  document.getElementById("qs-intro").style.display = "none";
  document.getElementById("qs-quiz").style.display = "block";
  currentIndex = 0;
  userAnswers = [];
  renderQuestion();
}

// ─────────────────────────────────────────────
//  RENDER CURRENT QUESTION
// ─────────────────────────────────────────────
function renderQuestion() {
  const q = quizQuestions[currentIndex];
  const total = quizQuestions.length;

  // Progress bar
  const pct = Math.round((currentIndex / total) * 100);
  document.getElementById("qs-progress-bar").style.width = pct + "%";
  document.getElementById("qs-progress-label").textContent =
    `Question ${currentIndex + 1} of ${total}`;

  // Tag + Question
  document.getElementById("qs-q-tag").textContent = `${q.icon} ${q.title}`;
  document.getElementById("qs-question-text").textContent = q.question;

  // Options
  const optionsEl = document.getElementById("qs-options");
  optionsEl.innerHTML = q.options.map((opt, i) =>
    `<button class="qs-option-btn" data-opt="${i}">${opt}</button>`
  ).join("");

  // Reset feedback & next button
  const feedbackEl = document.getElementById("qs-feedback");
  feedbackEl.style.display = "none";
  feedbackEl.innerHTML = "";
  document.getElementById("qs-next-btn").style.display = "none";

  // Bind option clicks
  document.querySelectorAll(".qs-option-btn").forEach(btn => {
    btn.addEventListener("click", (e) => handleAnswer(parseInt(e.target.getAttribute("data-opt"))));
  });
}

// ─────────────────────────────────────────────
//  HANDLE USER'S ANSWER SELECTION
// ─────────────────────────────────────────────
function handleAnswer(selectedIndex) {
  const q = quizQuestions[currentIndex];
  const isCorrect = selectedIndex === q.correctIndex;

  // Save the answer
  userAnswers.push({ selected: selectedIndex, correct: q.correctIndex, isCorrect });

  // Lock all option buttons
  document.querySelectorAll(".qs-option-btn").forEach((btn, i) => {
    btn.disabled = true;
    if (i === q.correctIndex) {
      btn.classList.add("qs-opt-correct");
    } else if (i === selectedIndex && !isCorrect) {
      btn.classList.add("qs-opt-wrong");
    } else {
      btn.style.opacity = "0.4";
    }
  });

  // Show feedback
  const feedbackEl = document.getElementById("qs-feedback");
  if (isCorrect) {
    feedbackEl.innerHTML = `
      <div class="qs-feedback-correct">
        ✅ <strong>Correct!</strong><br/>
        <span>${q.explanation}</span>
      </div>`;
  } else {
    const wrongAnswer = q.options[selectedIndex];
    const rightAnswer = q.options[q.correctIndex];
    feedbackEl.innerHTML = `
      <div class="qs-feedback-wrong">
        ❌ <strong>Incorrect.</strong> You selected: <em>"${wrongAnswer}"</em><br/>
        ✅ <strong>Correct Answer:</strong> <em>"${rightAnswer}"</em><br/><br/>
        <span>${q.explanation}</span>
      </div>`;
  }
  feedbackEl.style.display = "block";

  // Show next/finish button
  const nextBtn = document.getElementById("qs-next-btn");
  const isLast = currentIndex === quizQuestions.length - 1;
  nextBtn.textContent = isLast ? "🏁 See My Results" : "Next Question →";
  nextBtn.style.display = "block";
  nextBtn.onclick = isLast ? showResults : () => {
    currentIndex++;
    renderQuestion();
  };
}

// ─────────────────────────────────────────────
//  SHOW RESULTS PAGE
// ─────────────────────────────────────────────
function showResults() {
  document.getElementById("qs-quiz").style.display = "none";
  document.getElementById("qs-results").style.display = "block";

  const total = quizQuestions.length;
  const correct = userAnswers.filter(a => a.isCorrect).length;
  const pct = Math.round((correct / total) * 100);

  // Score circle
  const circleEl = document.getElementById("qs-score-circle");
  document.getElementById("qs-score-pct").textContent = pct + "%";

  if (pct === 100) {
    circleEl.style.borderColor = "#10B981";
    circleEl.style.color = "#10B981";
    document.getElementById("qs-results-title").textContent = "🏆 Perfect Score! Excellent Work!";
    document.getElementById("qs-results-desc").textContent =
      "You answered every question correctly. You are well-equipped to identify these cyber threats in the future. Stay safe out there!";
  } else if (pct >= 60) {
    circleEl.style.borderColor = "#F59E0B";
    circleEl.style.color = "#F59E0B";
    document.getElementById("qs-results-title").textContent = "👍 Good Effort!";
    document.getElementById("qs-results-desc").textContent =
      `You got ${correct} out of ${total} correct. Review the explanations below to strengthen the areas you missed.`;
  } else {
    circleEl.style.borderColor = "#EF4444";
    circleEl.style.color = "#EF4444";
    document.getElementById("qs-results-title").textContent = "📚 Keep Learning!";
    document.getElementById("qs-results-desc").textContent =
      `You got ${correct} out of ${total} correct. That's okay — that's exactly why ScamShield's JIT education is here. Review the answers below carefully.`;
  }

  // Build breakdown
  const breakdownEl = document.getElementById("qs-breakdown");
  breakdownEl.innerHTML = quizQuestions.map((q, i) => {
    const a = userAnswers[i];
    const statusClass = a.isCorrect ? "qs-bd-correct" : "qs-bd-wrong";
    const statusIcon = a.isCorrect ? "✅" : "❌";
    const wrongLine = !a.isCorrect ? `
      <div class="qs-bd-your-ans">Your answer: <span class="qs-wrong-ans">${q.options[a.selected]}</span></div>
      <div class="qs-bd-right-ans">Correct answer: <span class="qs-right-ans">${q.options[a.correct]}</span></div>
    ` : `<div class="qs-bd-your-ans">Your answer: <span class="qs-right-ans">${q.options[a.selected]}</span></div>`;

    return `
      <div class="qs-bd-item ${statusClass}">
        <div class="qs-bd-header">
          <span class="qs-bd-icon">${statusIcon}</span>
          <span class="qs-bd-qtag">${q.icon} ${q.title}</span>
        </div>
        <p class="qs-bd-question">${q.question}</p>
        ${wrongLine}
        <div class="qs-bd-explanation">💡 ${q.explanation}</div>
      </div>
    `;
  }).join("");
}
