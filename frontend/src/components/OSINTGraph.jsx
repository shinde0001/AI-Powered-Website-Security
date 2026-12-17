import { useEffect, useRef, useState } from 'react';
import ForceGraph2D from 'react-force-graph-2d';
import './OSINTGraph.css';

/**
 * Maltego-style visual intelligence graph for OSINT results.
 * Handles: account exposure, breaches, DNS intel, PGP keys, identity, phone metadata.
 */
export default function OSINTGraph({ results }) {
  const fgRef = useRef();
  const [graphData, setGraphData] = useState({ nodes: [], links: [] });
  const [dimensions, setDimensions] = useState({ width: 800, height: 500 });
  const containerRef = useRef();

  useEffect(() => {
    const updateDimensions = () => {
      if (containerRef.current) {
        setDimensions({ width: containerRef.current.offsetWidth, height: 500 });
      }
    };
    window.addEventListener('resize', updateDimensions);
    updateDimensions();
    return () => window.removeEventListener('resize', updateDimensions);
  }, []);

  useEffect(() => {
    if (!results || !results.findings) return;

    const target = results.target_url;
    const isPhone = target.startsWith('+');
    const nodes = [{ id: target, name: target, group: isPhone ? 'phone' : 'email', val: 12 }];
    const links = [];
    const added = new Set([target]);

    const addNode = (id, name, group, val, parentId, linkName) => {
      if (added.has(id)) return;
      added.add(id);
      nodes.push({ id, name, group, val: val || 3 });
      links.push({ source: parentId || target, target: id, name: linkName || '' });
    };

    results.findings.forEach((f, i) => {
      const finding = f.finding || '';
      const desc = f.description || '';
      const category = f.category || '';

      // --- Data Breaches ---
      if (finding.includes('Data Breach') && !finding.includes('No Data')) {
        const bid = `breach-hub-${i}`;
        addNode(bid, `Breaches`, 'breach', 6, target, 'Breached In');
        // Extract individual breach names from markdown list items
        const breachNames = desc.match(/\*\*([^*]+)\*\*/g) || [];
        breachNames.slice(0, 15).forEach(raw => {
          const name = raw.replace(/\*\*/g, '').trim();
          if (name && name.length > 2 && name.length < 60) {
            addNode(`b-${name}`, name, 'breach_site', 2, bid, 'Includes');
          }
        });
      }

      // --- Paste Dumps ---
      if (finding.includes('Paste Dump')) {
        addNode(`paste-${i}`, 'Paste Dumps', 'breach', 4, target, 'Leaked In');
      }

      // --- Account Exposure (username hunt) ---
      if (finding.includes('Found on') && finding.includes('Platform')) {
        const hubId = `accounts-hub-${i}`;
        addNode(hubId, 'Accounts', 'social', 7, target, 'Username On');
        // Extract platform names
        const platforms = desc.match(/\*\*([A-Za-z.]+)\*\* \[/g) || [];
        platforms.forEach(raw => {
          const name = raw.replace(/\*\*/g, '').replace(' [', '').trim();
          if (name) addNode(`acct-${name}`, name, 'platform', 3, hubId, '');
        });
      }

      // --- Email Registration (holehe) ---
      if (finding.includes('Registered on') && finding.includes('Services')) {
        const hubId = `reg-hub-${i}`;
        addNode(hubId, 'Registered Services', 'social', 6, target, 'Email On');
        const services = desc.match(/\*\*([^*]+)\*\*/g) || [];
        services.slice(0, 15).forEach(raw => {
          const name = raw.replace(/\*\*/g, '').trim();
          if (name && name.length > 1 && name.length < 40) {
            addNode(`reg-${name}`, name, 'platform', 2, hubId, '');
          }
        });
      }

      // --- Email DNS Intelligence ---
      if (category === 'Email Security' && !finding.includes('Properly Secured')) {
        addNode(`dns-${i}`, 'Email Security', 'dns', 4, target, 'Domain');
        if (desc.includes('SPF') && desc.includes('❌')) {
          addNode('no-spf', 'No SPF', 'warning', 2, `dns-${i}`, 'Missing');
        }
        if (desc.includes('DMARC') && desc.includes('❌')) {
          addNode('no-dmarc', 'No DMARC', 'warning', 2, `dns-${i}`, 'Missing');
        }
      }

      // --- PGP Key ---
      if (finding.includes('PGP')) {
        addNode(`pgp-${i}`, 'PGP Key', 'crypto', 4, target, 'Has Key');
      }

      // --- Google Ecosystem ---
      if (finding.includes('Google') && finding.includes('Profiling')) {
        const gid = `google-${i}`;
        addNode(gid, 'Google Ecosystem', 'ecosystem', 5, target, 'Linked To');
        ['Maps', 'Calendar', 'YouTube', 'Photos'].forEach(svc => {
          addNode(`g-${svc}`, svc, 'service', 2, gid, '');
        });
      }

      // --- Corporate Infrastructure ---
      if (category === 'Corporate Exposure') {
        addNode(`corp-${i}`, 'Corporate Domain', 'corporate', 5, target, 'Works At');
      }

      // --- Identity (Gravatar) ---
      if (desc.includes('Real Name')) {
        const nameMatch = desc.match(/Real Name [^:]+:\*?\*? ?([^\n*]+)/);
        if (nameMatch && nameMatch[1] && !nameMatch[1].includes('N/A')) {
          addNode('identity', nameMatch[1].trim(), 'identity', 6, target, 'Identified As');
        }
      }

      // --- Location ---
      if (desc.includes('Location:') || desc.includes('Country/Location:')) {
        const locMatch = desc.match(/(?:Country\/)?Location:\*?\*? ?([^\n*]+)/);
        if (locMatch && locMatch[1]) {
          const loc = locMatch[1].trim();
          if (loc !== 'Unknown' && loc !== 'N/A') {
            addNode(`loc-${loc}`, loc, 'location', 4, target, 'Located In');
          }
        }
      }

      // --- Phone: Carrier ---
      if (desc.includes('Carrier/Network:')) {
        const carrierMatch = desc.match(/Carrier\/Network:\*?\*? ?([^\n*]+)/);
        if (carrierMatch && carrierMatch[1] && carrierMatch[1].trim() !== 'Unknown') {
          addNode('carrier', carrierMatch[1].trim(), 'carrier', 4, target, 'Carrier');
        }
      }

      // --- Phone: SIM-Swap Risk ---
      if (finding.includes('SIM-Swap')) {
        addNode(`sim-${i}`, 'SIM-Swap Risk', 'warning', 5, target, 'Vulnerable To');
      }
    });

    setGraphData({ nodes, links });
  }, [results]);

  const getNodeColor = (node) => {
    const colors = {
      email: '#06d6a0',
      phone: '#118ab2',
      breach: '#ef476f',
      breach_site: '#ff8fa3',
      social: '#ffd166',
      platform: '#ffb347',
      location: '#073b4c',
      identity: '#a020f0',
      dns: '#4ecdc4',
      warning: '#ff6b6b',
      crypto: '#c77dff',
      ecosystem: '#4361ee',
      service: '#7209b7',
      corporate: '#3a86a7',
      carrier: '#48bfe3',
    };
    return colors[node.group] || '#ffffff';
  };

  return (
    <div className="osint-graph-wrapper" ref={containerRef}>
      <h3 className="graph-title">Intelligence Graph</h3>
      <div className="graph-legend">
        {[
          ['#06d6a0', 'Target'], ['#ffd166', 'Accounts'], ['#ef476f', 'Breaches'],
          ['#a020f0', 'Identity'], ['#073b4c', 'Location'], ['#4ecdc4', 'DNS'],
          ['#c77dff', 'Crypto'], ['#4361ee', 'Ecosystem'], ['#ff6b6b', 'Risk'],
        ].map(([color, label]) => (
          <span key={label} className="legend-item">
            <span className="legend-dot" style={{ backgroundColor: color }} />
            {label}
          </span>
        ))}
      </div>
      <div className="graph-container">
        {graphData.nodes.length > 1 ? (
          <ForceGraph2D
            ref={fgRef}
            width={dimensions.width}
            height={dimensions.height}
            graphData={graphData}
            nodeLabel="name"
            nodeColor={getNodeColor}
            nodeRelSize={6}
            linkLabel="name"
            linkColor={() => 'rgba(255, 255, 255, 0.15)'}
            linkDirectionalParticles={2}
            linkDirectionalParticleSpeed={0.004}
            backgroundColor="rgba(10, 14, 26, 0.5)"
            cooldownTicks={80}
            onNodeClick={node => {
              fgRef.current.centerAt(node.x, node.y, 1000);
              fgRef.current.zoom(6, 1500);
            }}
            nodeCanvasObject={(node, ctx, globalScale) => {
              const size = node.val || 3;
              const fontSize = Math.max(10 / globalScale, 1.5);
              const label = node.name.length > 20 ? node.name.slice(0, 18) + '…' : node.name;

              ctx.beginPath();
              ctx.arc(node.x, node.y, size, 0, 2 * Math.PI);
              ctx.fillStyle = getNodeColor(node);
              ctx.fill();
              ctx.strokeStyle = 'rgba(255,255,255,0.3)';
              ctx.lineWidth = 0.5;
              ctx.stroke();

              if (globalScale > 1.5 || node.val >= 5) {
                ctx.font = `${fontSize}px Sans-Serif`;
                ctx.textAlign = 'center';
                ctx.textBaseline = 'top';
                ctx.fillStyle = 'rgba(255,255,255,0.85)';
                ctx.fillText(label, node.x, node.y + size + 2);
              }
            }}
          />
        ) : (
          <div className="graph-loading">Analyzing intelligence linkages...</div>
        )}
      </div>
    </div>
  );
}
