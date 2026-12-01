package app.guypro.vault;

import android.os.Bundle;
import android.view.WindowManager;
import com.getcapacitor.BridgeActivity;

public class MainActivity extends BridgeActivity {
    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(SecurePlugin.class);
        super.onCreate(savedInstanceState);
        // Hide the vault from screenshots, screen recording and the recent-apps preview by default.
        // The app can turn this off in Settings > Block screenshots.
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
    }
}
