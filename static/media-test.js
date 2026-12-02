const startMediaTest = document.getElementById('startMediaTest');
const stopMediaTest = document.getElementById('stopMediaTest');
const mediaPreview = document.getElementById('mediaPreview');
const mediaTestStatus = document.getElementById('mediaTestStatus');
let mediaStream;

function stopMedia() {
    if (mediaStream) {
        mediaStream.getTracks().forEach((track) => track.stop());
        mediaStream = undefined;
    }

    mediaPreview.srcObject = null;
    mediaPreview.hidden = true;
    startMediaTest.hidden = false;
    stopMediaTest.hidden = true;
}

function showMediaError(error) {
    const messages = {
        NotAllowedError: 'لم يتم السماح بالكاميرا أو المايك. يمكنك تغيير الإذن من إعدادات المتصفح.',
        NotFoundError: 'لم يتم العثور على كاميرا أو مايك متصل بالجهاز.',
        NotReadableError: 'تعذر تشغيل الكاميرا أو المايك. قد يكونان مستخدمين في تطبيق آخر.',
        OverconstrainedError: 'الكاميرا أو المايك المتاح لا يدعم متطلبات الاختبار.',
        SecurityError: 'المتصفح منع الوصول للكاميرا أو المايك لأسباب أمنية.'
    };

    mediaTestStatus.textContent = messages[error.name] || 'تعذر بدء الاختبار. تحقق من إعدادات الجهاز والمتصفح وحاول مرة أخرى.';
}

startMediaTest.addEventListener('click', async () => {
    if (!window.isSecureContext || !navigator.mediaDevices?.getUserMedia) {
        mediaTestStatus.textContent = 'يلزم فتح الموقع عبر HTTPS أو localhost لاستخدام الكاميرا والمايك.';
        return;
    }

    startMediaTest.disabled = true;
    mediaTestStatus.textContent = 'في انتظار إذن المتصفح...';

    try {
        mediaStream = await navigator.mediaDevices.getUserMedia({ audio: true, video: true });
        mediaPreview.srcObject = mediaStream;
        await mediaPreview.play();
        mediaPreview.hidden = false;
        startMediaTest.hidden = true;
        stopMediaTest.hidden = false;
        mediaTestStatus.textContent = 'الاختبار يعمل على جهازك فقط. اضغط إيقاف عند الانتهاء.';

        mediaStream.getTracks().forEach((track) => {
            track.addEventListener('ended', () => {
                if (!mediaStream) return;
                stopMedia();
                mediaTestStatus.textContent = 'توقف تشغيل الكاميرا أو المايك.';
            }, { once: true });
        });
    } catch (error) {
        stopMedia();
        showMediaError(error);
    } finally {
        startMediaTest.disabled = false;
    }
});

stopMediaTest.addEventListener('click', () => {
    stopMedia();
    mediaTestStatus.textContent = 'تم إيقاف الكاميرا والمايك.';
});

window.addEventListener('pagehide', stopMedia);
