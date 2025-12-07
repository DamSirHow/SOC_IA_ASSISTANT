document.addEventListener('DOMContentLoaded', () => {
    const uploadForm = document.getElementById('uploadForm');
    const fileInput = document.getElementById('fileInput');
    const statusMessage = document.getElementById('statusMessage');
    const downloadLinkContainer = document.getElementById('downloadLinkContainer');
    const downloadLink = document.getElementById('downloadLink');
    const copyButton = document.getElementById('copyButton');

    uploadForm.addEventListener('submit', async (e) => {
        e.preventDefault(); // Empêche le rechargement de la page

        if (fileInput.files.length === 0) {
            statusMessage.textContent = 'Veuillez sélectionner un fichier à télécharger.';
            return;
        }

        const file = fileInput.files[0];
        const formData = new FormData();
        formData.append('file', file);

        statusMessage.textContent = 'Téléchargement en cours...';
        downloadLinkContainer.style.display = 'none'; // Cacher le lien précédent

        try {
            const response = await fetch('/upload', {
                method: 'POST',
                body: formData
            });

            const data = await response.json();

            if (data.success) {
                statusMessage.textContent = 'Fichier téléchargé avec succès !';
                const fullDownloadUrl = window.location.origin + '/' + data.filePath;
                downloadLink.href = fullDownloadUrl;
                downloadLink.textContent = fullDownloadUrl;
                downloadLinkContainer.style.display = 'block';
            } else {
                statusMessage.textContent = 'Erreur lors du téléchargement : ' + (data.message || 'Une erreur inconnue est survenue.');
            }
        } catch (error) {
            console.error('Erreur:', error);
            statusMessage.textContent = 'Erreur de connexion au serveur ou problème inattendu.';
        }
    });

    copyButton.addEventListener('click', () => {
        const textToCopy = downloadLink.textContent;
        navigator.clipboard.writeText(textToCopy).then(() => {
            alert('Lien copié dans le presse-papiers !');
        }).catch(err => {
            console.error('Erreur lors de la copie du lien:', err);
            alert('Impossible de copier le lien. Veuillez le copier manuellement.');
        });
    });
});
