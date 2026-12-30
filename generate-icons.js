const fs = require('fs');
const { createCanvas } = require('canvas');

// Couleurs du thème
const NAVY = '#142746';
const BLUE = '#2864dc';
const WHITE = '#fff';

function drawIcon(size) {
  const canvas = createCanvas(size, size);
  const ctx = canvas.getContext('2d');
  
  // Fond dégradé
  const gradient = ctx.createLinearGradient(0, 0, size, size);
  gradient.addColorStop(0, NAVY);
  gradient.addColorStop(1, BLUE);
  ctx.fillStyle = gradient;
  ctx.fillRect(0, 0, size, size);
  
  // Cercle central
  const cx = size / 2;
  const cy = size / 2;
  const r = size * 0.35;
  
  ctx.beginPath();
  ctx.arc(cx, cy, r, 0, Math.PI * 2);
  ctx.fillStyle = 'rgba(255,255,255,0.15)';
  ctx.fill();
  
  // Icône livre/stylo
  ctx.fillStyle = WHITE;
  ctx.font = `bold ${size * 0.45}px "Segoe UI", Arial, sans-serif`;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillText('📘', cx, cy + size * 0.02);
  
  return canvas.toBuffer('image/png');
}

const sizes = [72, 96, 128, 144, 152, 192, 384, 512];

sizes.forEach(size => {
  const png = drawIcon(size);
  fs.writeFileSync(`icons/icon-${size}x${size}.png`, png);
  console.log(`Généré: icon-${size}x${size}.png (${png.length} octets)`);
});

console.log('Toutes les icônes générées !');
