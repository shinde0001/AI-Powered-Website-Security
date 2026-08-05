import { useEffect, useRef, useState } from 'react';
import ForceGraph2D from 'react-force-graph-2d';
import './OSINTGraph.css';

/**
 * Maltego-style visual intelligence graph for OSINT results.
 */
export default function OSINTGraph({ results }) {
  const fgRef = useRef();
  const [graphData, setGraphData] = useState({ nodes: [], links: [] });
  const [dimensions, setDimensions] = useState({ width: 800, height: 400 });
  const containerRef = useRef();

  useEffect(() => {
    // Responsive sizing
    const updateDimensions = () => {
      if (containerRef.current) {
        setDimensions({
          width: containerRef.current.offsetWidth,
          height: 400
        });
      }
    };
    
    window.addEventListener('resize', updateDimensions);
    updateDimensions();
    
    return () => window.removeEventListener('resize', updateDimensions);
  }, []);

  useEffect(() => {
    if (!results || !results.findings) return;

    // Transform OSINT findings into Maltego-style nodes and links
    const target = results.target_url;
    const isPhone = target.startsWith('+');
    const nodes = [
      { 
        id: target, 
        name: target, 
        group: isPhone ? 'phone' : 'email',
        val: 10 // Central node is larger
      }
    ];
    const links = [];
    
    // Process findings
    results.findings.forEach((finding, index) => {
      // Data Breach
      if (finding.finding.includes('Data Breach') && !finding.finding.includes('No Data')) {
        const breachNodeId = `breach-${index}`;
        nodes.push({ id: breachNodeId, name: 'Data Breaches', group: 'breach', val: 5 });
        links.push({ source: target, target: breachNodeId, name: 'Found In' });
        
        // Try to extract individual breaches if possible
        const lines = finding.description.split('\n');
        const listLine = lines[lines.length - 1];
        if (listLine && listLine.includes(',')) {
           listLine.split(',').forEach(b => {
             const cleanB = b.trim();
             if (cleanB) {
                nodes.push({ id: cleanB, name: cleanB, group: 'breach_site', val: 2 });
                links.push({ source: breachNodeId, target: cleanB, name: 'Includes' });
             }
           });
        }
      }
      
      // Social/Accounts
      if (finding.finding.includes('Accounts Found')) {
        const accountsNodeId = `accounts-${index}`;
        nodes.push({ id: accountsNodeId, name: 'Social Accounts', group: 'social', val: 5 });
        links.push({ source: target, target: accountsNodeId, name: 'Registered To' });
      }
      
      // Location/Metadata (Phone/Gravatar)
      if (finding.description.includes('Location:') || finding.description.includes('Country/Location:')) {
        const locMatch = finding.description.match(/(?:Country\/)?Location:\** ([^\n]+)/);
        if (locMatch && locMatch[1] && locMatch[1].trim() !== 'Unknown' && locMatch[1].trim() !== 'N/A') {
          const loc = locMatch[1].trim();
          nodes.push({ id: loc, name: loc, group: 'location', val: 4 });
          links.push({ source: target, target: loc, name: 'Located In' });
        }
      }
      
      // Real Name (Gravatar)
      if (finding.description.includes('Real Name')) {
         const nameMatch = finding.description.match(/Real Name [^:]+:\** ([^\n]+)/);
         if (nameMatch && nameMatch[1]) {
           const name = nameMatch[1].trim();
           nodes.push({ id: 'name', name: name, group: 'identity', val: 6 });
           links.push({ source: target, target: 'name', name: 'Identified As' });
         }
      }
    });

    setGraphData({ nodes, links });
  }, [results]);

  // Colors based on group
  const getNodeColor = (node) => {
    switch (node.group) {
      case 'email': return '#06d6a0'; // Cyan
      case 'phone': return '#118ab2'; // Blue
      case 'breach': return '#ef476f'; // Red
      case 'breach_site': return '#ff8fa3'; // Light Red
      case 'social': return '#ffd166'; // Yellow
      case 'location': return '#073b4c'; // Dark Blue
      case 'identity': return '#a020f0'; // Purple
      default: return '#ffffff';
    }
  };

  return (
    <div className="osint-graph-wrapper" ref={containerRef}>
      <h3 className="graph-title">Interactive Intelligence Graph</h3>
      <div className="graph-container">
        {graphData.nodes.length > 0 ? (
          <ForceGraph2D
            ref={fgRef}
            width={dimensions.width}
            height={dimensions.height}
            graphData={graphData}
            nodeLabel="name"
            nodeColor={getNodeColor}
            nodeRelSize={6}
            linkColor={() => 'rgba(255, 255, 255, 0.2)'}
            linkDirectionalParticles={2}
            linkDirectionalParticleSpeed={d => 0.005}
            backgroundColor="rgba(10, 14, 26, 0.5)"
            onNodeClick={node => {
              // Center/zoom on node
              fgRef.current.centerAt(node.x, node.y, 1000);
              fgRef.current.zoom(8, 2000);
            }}
          />
        ) : (
          <div className="graph-loading">Analyzing intelligence linkages...</div>
        )}
      </div>
    </div>
  );
}
