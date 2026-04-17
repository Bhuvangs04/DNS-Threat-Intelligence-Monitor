/**
 * Charts Module — Chart.js setup with dark theme
 */
const ChartsManager = (() => {
  let timelineChart = null;
  let queryTypeChart = null;

  // Dark theme defaults
  const CHART_COLORS = {
    cyan: '#00f0ff',
    cyanAlpha: 'rgba(0, 240, 255, 0.15)',
    purple: '#7c3aed',
    purpleAlpha: 'rgba(124, 58, 237, 0.15)',
    red: '#ef4444',
    orange: '#f97316',
    yellow: '#eab308',
    blue: '#3b82f6',
    green: '#10b981',
    pink: '#ec4899',
    grid: 'rgba(255, 255, 255, 0.04)',
    text: '#8892a8',
  };

  // Chart.js global defaults for dark theme
  Chart.defaults.color = CHART_COLORS.text;
  Chart.defaults.borderColor = CHART_COLORS.grid;
  Chart.defaults.font.family = "'Inter', sans-serif";
  Chart.defaults.font.size = 11;
  Chart.defaults.plugins.legend.labels.usePointStyle = true;
  Chart.defaults.plugins.legend.labels.pointStyleWidth = 10;
  Chart.defaults.plugins.legend.labels.padding = 16;

  // Timeline data buffers
  const MAX_TIMELINE_POINTS = 30;
  const timelineData = {
    labels: [],
    queries: [],
    threats: [],
  };

  function initTimeline() {
    const ctx = document.getElementById('chart-timeline');
    if (!ctx) return;

    // Pre-fill with empty data
    for (let i = MAX_TIMELINE_POINTS; i > 0; i--) {
      timelineData.labels.push('');
      timelineData.queries.push(0);
      timelineData.threats.push(0);
    }

    timelineChart = new Chart(ctx, {
      type: 'line',
      data: {
        labels: timelineData.labels,
        datasets: [
          {
            label: 'Total Queries',
            data: timelineData.queries,
            borderColor: CHART_COLORS.cyan,
            backgroundColor: CHART_COLORS.cyanAlpha,
            borderWidth: 2,
            fill: true,
            tension: 0.4,
            pointRadius: 0,
            pointHoverRadius: 4,
            pointHoverBackgroundColor: CHART_COLORS.cyan,
          },
          {
            label: 'Threats',
            data: timelineData.threats,
            borderColor: CHART_COLORS.red,
            backgroundColor: 'rgba(239, 68, 68, 0.1)',
            borderWidth: 2,
            fill: true,
            tension: 0.4,
            pointRadius: 0,
            pointHoverRadius: 4,
            pointHoverBackgroundColor: CHART_COLORS.red,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        interaction: {
          mode: 'index',
          intersect: false,
        },
        plugins: {
          legend: {
            position: 'top',
            align: 'end',
          },
          tooltip: {
            backgroundColor: '#1a2340',
            borderColor: 'rgba(255,255,255,0.1)',
            borderWidth: 1,
            titleFont: { weight: '600' },
            padding: 10,
            cornerRadius: 8,
          },
        },
        scales: {
          x: {
            display: true,
            grid: { display: false },
            ticks: { maxRotation: 0, autoSkip: true, maxTicksLimit: 8 },
          },
          y: {
            display: true,
            beginAtZero: true,
            grid: { color: CHART_COLORS.grid },
            ticks: {
              padding: 8,
              callback: (val) => val % 1 === 0 ? val : '',
            },
          },
        },
        animation: {
          duration: 400,
          easing: 'easeOutQuart',
        },
      },
    });
  }

  function initQueryTypes() {
    const ctx = document.getElementById('chart-query-types');
    if (!ctx) return;

    queryTypeChart = new Chart(ctx, {
      type: 'doughnut',
      data: {
        labels: ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS'],
        datasets: [{
          data: [0, 0, 0, 0, 0, 0],
          backgroundColor: [
            CHART_COLORS.cyan,
            CHART_COLORS.purple,
            CHART_COLORS.pink,
            CHART_COLORS.orange,
            CHART_COLORS.green,
            CHART_COLORS.blue,
          ],
          borderWidth: 0,
          hoverBorderWidth: 2,
          hoverBorderColor: '#ffffff',
          spacing: 2,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        cutout: '65%',
        plugins: {
          legend: {
            position: 'bottom',
            labels: {
              padding: 12,
              font: { size: 10 },
            },
          },
          tooltip: {
            backgroundColor: '#1a2340',
            borderColor: 'rgba(255,255,255,0.1)',
            borderWidth: 1,
            padding: 10,
            cornerRadius: 8,
            callbacks: {
              label: (ctx) => `${ctx.label}: ${ctx.parsed} queries`,
            },
          },
        },
        animation: {
          animateRotate: true,
          animateScale: false,
          duration: 600,
        },
      },
    });
  }

  // Accumulator for timeline bucketing
  let queryAccumulator = 0;
  let threatAccumulator = 0;

  function addQueryToTimeline(isQuery) {
    queryAccumulator++;
  }

  function addThreatToTimeline() {
    threatAccumulator++;
  }

  // Flush accumulated data every 3 seconds
  function startTimelineUpdater() {
    setInterval(() => {
      if (!timelineChart) return;

      const now = new Date();
      const label = now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });

      timelineData.labels.push(label);
      timelineData.queries.push(queryAccumulator);
      timelineData.threats.push(threatAccumulator);

      if (timelineData.labels.length > MAX_TIMELINE_POINTS) {
        timelineData.labels.shift();
        timelineData.queries.shift();
        timelineData.threats.shift();
      }

      timelineChart.data.labels = [...timelineData.labels];
      timelineChart.data.datasets[0].data = [...timelineData.queries];
      timelineChart.data.datasets[1].data = [...timelineData.threats];
      timelineChart.update('none');

      queryAccumulator = 0;
      threatAccumulator = 0;
    }, 3000);
  }

  // Query type counter
  const queryTypeCounts = { A: 0, AAAA: 0, MX: 0, TXT: 0, CNAME: 0, NS: 0 };

  function updateQueryType(type) {
    const key = type.toUpperCase();
    if (key in queryTypeCounts) {
      queryTypeCounts[key]++;
    }
  }

  // Flush query type chart every 5 seconds
  function startQueryTypeUpdater() {
    setInterval(() => {
      if (!queryTypeChart) return;
      queryTypeChart.data.datasets[0].data = [
        queryTypeCounts.A,
        queryTypeCounts.AAAA,
        queryTypeCounts.MX,
        queryTypeCounts.TXT,
        queryTypeCounts.CNAME,
        queryTypeCounts.NS,
      ];
      queryTypeChart.update('none');
    }, 5000);
  }

  function init() {
    initTimeline();
    initQueryTypes();
    startTimelineUpdater();
    startQueryTypeUpdater();
  }

  return { init, addQueryToTimeline, addThreatToTimeline, updateQueryType };
})();
