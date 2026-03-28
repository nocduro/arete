function showToast(message, type) {
    var container = document.getElementById('toast');
    var item = document.createElement('article');
    item.setAttribute('role', 'alert');
    var color = type === 'error' ? '#c62828' : '#2e7d32';
    item.innerHTML = '<span style="color:' + color + '">&#9679;</span> ' + message;
    container.appendChild(item);
    setTimeout(function() { item.remove(); }, 5000);
}

document.addEventListener('htmx:responseError', function(e) {
    showToast(e.detail.xhr.status + ': request failed', 'error');
});

// Success/info toasts via HX-Trigger: {"showToast": {"message": "...", "level": "success"}}
document.addEventListener('showToast', function(e) {
    showToast(e.detail.message, e.detail.level || 'success');
});
