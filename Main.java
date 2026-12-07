import javax.swing.*;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.*;
import java.io.File;

public class Main {
    private final AuthService auth = new AuthService();
    private final PcapAnalyzer analyzer = new PcapAnalyzer();
    private JFrame frame;
    private String currentUser = "Guest";

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> new Main().showLogin());
    }

    private void setup(String title) {
        frame = new JFrame(title);
        frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        frame.setSize(520, 390);
        frame.setLocationRelativeTo(null);
        frame.setResizable(false);
    }

    private JPanel panel(String title) {
        JPanel p = new JPanel(new GridBagLayout());
        p.setBorder(BorderFactory.createEmptyBorder(20, 30, 20, 30));
        p.setBackground(new Color(245, 248, 252));
        JLabel heading = new JLabel(title);
        heading.setFont(new Font("SansSerif", Font.BOLD, 24));
        heading.setForeground(new Color(30, 65, 105));
        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 0; c.gridy = 0; c.gridwidth = 2;
        c.insets = new Insets(8, 8, 18, 8);
        p.add(heading, c);
        return p;
    }

    private GridBagConstraints cell(int x, int y) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridx=x; c.gridy=y; c.insets=new Insets(7, 8, 7, 8);
        c.fill=GridBagConstraints.HORIZONTAL;
        c.weightx=(x==1 ? 1 : 0);
        return c;
    }

    private void showLogin() {
        setup("Network Log Analyzer");
        JPanel p = panel("NETWORK LOG ANALYZER");
        JTextField user = new JTextField(18);
        JPasswordField pass = new JPasswordField(18);

        p.add(new JLabel("Username"), cell(0,1)); p.add(user, cell(1,1));
        p.add(new JLabel("Password"), cell(0,2)); p.add(pass, cell(1,2));

        JButton login = new JButton("Login");
        JButton register = new JButton("Register");
        JButton guest = new JButton("Guest Login");
        JButton forgot = new JButton("Forgot Password");
        JPanel buttons = new JPanel(new GridLayout(2,2,8,8));
        buttons.setOpaque(false);
        buttons.add(login); buttons.add(register); buttons.add(guest); buttons.add(forgot);
        GridBagConstraints c=cell(0,3); c.gridwidth=2; p.add(buttons,c);

        login.addActionListener(e -> {
            if (auth.login(user.getText().trim(), new String(pass.getPassword()))) {
                currentUser=user.getText().trim(); showDashboard();
            } else {
                message("Invalid username or password.");
            }
        });
        register.addActionListener(e -> showRegister());
        guest.addActionListener(e -> { currentUser="Guest"; showDashboard(); });
        forgot.addActionListener(e -> showForgot());
        frame.setContentPane(p);
        frame.setVisible(true);
    }

    private void showRegister() {
        JPanel p = new JPanel(new GridLayout(0,2,8,8));
        JTextField user=new JTextField();
        JPasswordField pass=new JPasswordField();
        JTextField answer=new JTextField();
        p.add(new JLabel("Username:")); p.add(user);
        p.add(new JLabel("Password:")); p.add(pass);
        p.add(new JLabel("Recovery answer:")); p.add(answer);
        int result=JOptionPane.showConfirmDialog(frame,p,"Create Account",
                JOptionPane.OK_CANCEL_OPTION,JOptionPane.PLAIN_MESSAGE);
        if(result==JOptionPane.OK_OPTION) {
            if(user.getText().isBlank() || new String(pass.getPassword()).isBlank()
                    || answer.getText().isBlank()) {
                message("Please fill in every field.");
            } else if(auth.register(user.getText().trim(),new String(pass.getPassword()),answer.getText().trim())) {
                message("Registration successful. You can now log in.");
            }
        }
    }

    private void showForgot() {
        JPanel p=new JPanel(new GridLayout(0,2,8,8));
        JTextField user=new JTextField();
        JTextField answer=new JTextField();
        JPasswordField newPass=new JPasswordField();
        p.add(new JLabel("Username:")); p.add(user);
        p.add(new JLabel("Recovery answer:")); p.add(answer);
        p.add(new JLabel("New password:")); p.add(newPass);
        int result=JOptionPane.showConfirmDialog(frame,p,"Reset Password",
                JOptionPane.OK_CANCEL_OPTION,JOptionPane.PLAIN_MESSAGE);
        if(result==JOptionPane.OK_OPTION) {
            boolean ok=auth.resetPassword(user.getText().trim(),answer.getText().trim(),
                    new String(newPass.getPassword()));
            message(ok ? "Password reset successful." : "Details are incorrect or password is invalid.");
        }
    }

    private void showDashboard() {
        setup("Network Log Analyzer - Dashboard");
        JPanel p=panel("DASHBOARD");
        JLabel welcome=new JLabel("Welcome, "+currentUser);
        welcome.setFont(new Font("SansSerif",Font.PLAIN,16));
        JButton scan=new JButton("Scan PCAP File");
        JButton features=new JButton("Supported Features");
        JButton logout=new JButton("Logout");
        p.add(welcome,cell(0,1));
        GridBagConstraints c=cell(0,2); c.gridwidth=2; p.add(scan,c);
        c=cell(0,3); c.gridwidth=2; p.add(features,c);
        c=cell(0,4); c.gridwidth=2; p.add(logout,c);
        scan.addActionListener(e -> choosePcap());
        features.addActionListener(e -> showFeatures());
        logout.addActionListener(e -> showLogin());
        frame.setContentPane(p);
        frame.setVisible(true);
    }

    private void choosePcap() {
        JFileChooser chooser=new JFileChooser();
        chooser.setDialogTitle("Choose a PCAP file");
        chooser.setFileFilter(new FileNameExtensionFilter("PCAP files (*.pcap)", "pcap"));
        if(chooser.showOpenDialog(frame)!=JFileChooser.APPROVE_OPTION) return;

        File file=chooser.getSelectedFile();
        ScanReport report=analyzer.analyze(file.getAbsolutePath());
        StringBuilder text=new StringBuilder();
        text.append("File: ").append(file.getName()).append("\n\n")
            .append("Total packets: ").append(report.totalPackets).append("\n")
            .append("TCP packets: ").append(report.tcpPackets).append("\n")
            .append("UDP packets: ").append(report.udpPackets).append("\n\n")
            .append("THREAT ALERTS\n");
        if(report.alerts.isEmpty()) text.append("No suspicious patterns detected.");
        else for(String alert:report.alerts) text.append("WARNING: ").append(alert).append("\n");

        JTextArea area=new JTextArea(text.toString(),15,42);
        area.setEditable(false);
        area.setFont(new Font(Font.MONOSPACED,Font.PLAIN,13));
        JOptionPane.showMessageDialog(frame,new JScrollPane(area),"Scan Report",
                JOptionPane.INFORMATION_MESSAGE);
    }

    private void showFeatures() {
        JOptionPane.showMessageDialog(frame,
                "• PCAP file reading\n• TCP and UDP packet analysis\n"
                + "• TCP SYN scan detection\n• UDP scan detection\n"
                + "• UDP flood suspicion\n• Repeated TCP SYN detection\n"
                + "• Packet statistics",
                "Supported Features",JOptionPane.INFORMATION_MESSAGE);
    }

    private void message(String text) {
        JOptionPane.showMessageDialog(frame,text,"Network Log Analyzer",
                JOptionPane.INFORMATION_MESSAGE);
    }
}
