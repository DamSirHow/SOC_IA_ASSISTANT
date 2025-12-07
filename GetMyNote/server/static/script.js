document.addEventListener('DOMContentLoaded', () => {
    const uploadForm = document.getElementById('uploadForm');
    if (!uploadForm) return;

    const fileInput = document.getElementById('fileInput');
    const statusMessage = document.getElementById('statusMessage');

    uploadForm.addEventListener('submit', async (e) => {
        e.preventDefault(); // Empêche le rechargement de la page

        if (fileInput.files.length === 0) {
            statusMessage.textContent = 'Veuillez sélectionner un fichier à envoyer.';
            return;
        }

        const file = fileInput.files[0];
        const formData = new FormData();
        formData.append('file', file);

        statusMessage.textContent = 'Envoi en cours...';
        statusMessage.className = '';

        try {
            const response = await fetch('/upload', {
                method: 'POST',
                body: formData
            });

            // Check if response is ok and is JSON
            const contentType = response.headers.get("content-type");
            if (contentType && contentType.indexOf("application/json") !== -1) {
                const data = await response.json();
                 if (data.success) {
                    statusMessage.textContent = 'Fichier envoyé avec succès ! Rechargement de la page...';
                    statusMessage.className = 'success';
                    setTimeout(() => {
                        window.location.reload();
                    }, 1500);
                } else {
                    statusMessage.textContent = 'Erreur : ' + (data.message || 'Une erreur inconnue est survenue.');
                    statusMessage.className = 'error';
                }
            } else {
                // Not JSON (e.g. 500 HTML page)
                const text = await response.text();
                console.error("Server error response:", text);
                statusMessage.textContent = 'Erreur serveur (voir console pour détails): ' + response.status + ' ' + response.statusText;
                statusMessage.className = 'error';
            }

        } catch (error) {
            console.error('Erreur:', error);
            statusMessage.textContent = 'Erreur de connexion au serveur : ' + error.message;
            statusMessage.className = 'error';
        }
    });
});
