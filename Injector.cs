using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

// ─── Native API ───────────────────────────────────────────────
static class Native
{
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr VirtualAllocEx(IntPtr hProc, IntPtr addr, uint size, uint type, uint protect);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool WriteProcessMemory(IntPtr hProc, IntPtr addr, byte[] buf, uint size, out int written);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr CreateRemoteThread(IntPtr hProc, IntPtr attr, uint stack, IntPtr start, IntPtr param, uint flags, out int tid);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint WaitForSingleObject(IntPtr h, uint ms);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetExitCodeThread(IntPtr h, out uint code);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool VirtualFreeEx(IntPtr hProc, IntPtr addr, uint size, uint type);

    [DllImport("kernel32.dll")]
    public static extern IntPtr GetModuleHandle(string name);

    [DllImport("kernel32.dll", CharSet = CharSet.Ansi)]
    public static extern IntPtr GetProcAddress(IntPtr hMod, string name);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenThread(uint access, bool inherit, int tid);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint SuspendThread(IntPtr hThread);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint ResumeThread(IntPtr hThread);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint QueueUserAPC(IntPtr pfnAPC, IntPtr hThread, IntPtr dwData);

    [DllImport("ntdll.dll", SetLastError = true)]
    public static extern int NtCreateThreadEx(
        out IntPtr hThread, uint access, IntPtr objAttr,
        IntPtr hProc, IntPtr startAddr, IntPtr param,
        bool createSuspended, uint stackZero, uint stackCommit,
        uint stackReserve, IntPtr attrList);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool IsWow64Process(IntPtr hProc, out bool wow64);

    [Flags]
    public enum SnapshotFlags : uint { Thread = 0x04 }

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr CreateToolhelp32Snapshot(SnapshotFlags flags, uint pid);

    [StructLayout(LayoutKind.Sequential)]
    public struct THREADENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ThreadID;
        public uint th32OwnerProcessID;
        public int tpBasePri;
        public int tpDeltaPri;
        public uint dwFlags;
    }

    [DllImport("kernel32.dll")]
    public static extern bool Thread32First(IntPtr hSnap, ref THREADENTRY32 te);

    [DllImport("kernel32.dll")]
    public static extern bool Thread32Next(IntPtr hSnap, ref THREADENTRY32 te);

    public const uint PROCESS_ALL = 0x1FFFFF;
    public const uint MEM_COMMIT = 0x1000;
    public const uint MEM_RESERVE = 0x2000;
    public const uint MEM_RELEASE = 0x8000;
    public const uint PAGE_RW = 0x04;
    public const uint THREAD_ALL = 0x1FFFFF;
    public const uint THREAD_SET_CONTEXT = 0x0010;
    public const uint THREAD_SUSPEND_RESUME = 0x0002;
}

// ─── Injection Engine ─────────────────────────────────────────
enum InjectionMethod { CreateRemoteThread, NtCreateThreadEx, QueueUserAPC }

static class InjectionEngine
{
    // Shared: allocate + write DLL path into target process
    static IntPtr WriteDllPath(IntPtr hProc, string dllPath, out IntPtr loadLibAddr)
    {
        byte[] pathBytes = Encoding.Unicode.GetBytes(dllPath + "\0");
        uint sz = (uint)pathBytes.Length;

        IntPtr mem = Native.VirtualAllocEx(hProc, IntPtr.Zero, sz, Native.MEM_COMMIT | Native.MEM_RESERVE, Native.PAGE_RW);
        if (mem == IntPtr.Zero) { loadLibAddr = IntPtr.Zero; return IntPtr.Zero; }

        int written;
        if (!Native.WriteProcessMemory(hProc, mem, pathBytes, sz, out written))
        {
            Native.VirtualFreeEx(hProc, mem, 0, Native.MEM_RELEASE);
            loadLibAddr = IntPtr.Zero;
            return IntPtr.Zero;
        }

        loadLibAddr = Native.GetProcAddress(Native.GetModuleHandle("kernel32.dll"), "LoadLibraryW");
        return mem;
    }

    public static string Inject(int pid, string dllPath, InjectionMethod method)
    {
        string fullPath = Path.GetFullPath(dllPath);
        if (!File.Exists(fullPath)) return "DLL not found: " + fullPath;

        IntPtr hProc = Native.OpenProcess(Native.PROCESS_ALL, false, pid);
        if (hProc == IntPtr.Zero) return "OpenProcess failed (error " + Marshal.GetLastWin32Error() + "). Run as admin?";

        IntPtr loadLib;
        IntPtr remoteMem = WriteDllPath(hProc, fullPath, out loadLib);
        if (remoteMem == IntPtr.Zero) { Native.CloseHandle(hProc); return "Failed to write DLL path to target."; }
        if (loadLib == IntPtr.Zero) { Native.CloseHandle(hProc); return "Failed to resolve LoadLibraryW."; }

        string result;
        switch (method)
        {
            case InjectionMethod.CreateRemoteThread:
                result = InjectCRT(hProc, remoteMem, loadLib);
                break;
            case InjectionMethod.NtCreateThreadEx:
                result = InjectNtCreate(hProc, remoteMem, loadLib);
                break;
            case InjectionMethod.QueueUserAPC:
                result = InjectAPC(hProc, remoteMem, loadLib, pid);
                break;
            default:
                result = "Unknown method.";
                break;
        }

        Native.VirtualFreeEx(hProc, remoteMem, 0, Native.MEM_RELEASE);
        Native.CloseHandle(hProc);
        return result;
    }

    // Method 1: CreateRemoteThread
    static string InjectCRT(IntPtr hProc, IntPtr mem, IntPtr loadLib)
    {
        int tid;
        IntPtr hThread = Native.CreateRemoteThread(hProc, IntPtr.Zero, 0, loadLib, mem, 0, out tid);
        if (hThread == IntPtr.Zero)
            return "CreateRemoteThread failed (error " + Marshal.GetLastWin32Error() + ").";

        Native.WaitForSingleObject(hThread, 5000);
        uint code;
        Native.GetExitCodeThread(hThread, out code);
        Native.CloseHandle(hThread);

        return code != 0 ? null : "LoadLibraryW returned NULL in remote process.";
    }

    // Method 2: NtCreateThreadEx
    static string InjectNtCreate(IntPtr hProc, IntPtr mem, IntPtr loadLib)
    {
        IntPtr hThread;
        int status = Native.NtCreateThreadEx(out hThread, 0x1FFFFF, IntPtr.Zero, hProc, loadLib, mem, false, 0, 0, 0, IntPtr.Zero);

        if (status != 0 || hThread == IntPtr.Zero)
            return "NtCreateThreadEx failed (NTSTATUS 0x" + status.ToString("X8") + ").";

        Native.WaitForSingleObject(hThread, 5000);
        uint code;
        Native.GetExitCodeThread(hThread, out code);
        Native.CloseHandle(hThread);

        return code != 0 ? null : "LoadLibraryW returned NULL in remote process.";
    }

    // Method 3: QueueUserAPC — queues APC to all threads of the target
    static string InjectAPC(IntPtr hProc, IntPtr mem, IntPtr loadLib, int pid)
    {
        IntPtr snap = Native.CreateToolhelp32Snapshot(Native.SnapshotFlags.Thread, 0);
        if (snap == IntPtr.Zero || snap == (IntPtr)(-1))
            return "Failed to enumerate threads.";

        Native.THREADENTRY32 te = new Native.THREADENTRY32();
        te.dwSize = (uint)Marshal.SizeOf(typeof(Native.THREADENTRY32));

        bool queued = false;

        if (Native.Thread32First(snap, ref te))
        {
            do
            {
                if (te.th32OwnerProcessID == (uint)pid)
                {
                    IntPtr hThread = Native.OpenThread(Native.THREAD_SET_CONTEXT | Native.THREAD_SUSPEND_RESUME, false, (int)te.th32ThreadID);
                    if (hThread != IntPtr.Zero)
                    {
                        uint r = Native.QueueUserAPC(loadLib, hThread, mem);
                        if (r != 0) queued = true;
                        Native.CloseHandle(hThread);
                    }
                }
            } while (Native.Thread32Next(snap, ref te));
        }

        Native.CloseHandle(snap);
        return queued ? null : "QueueUserAPC failed — no alertable threads found.";
    }
}

// ─── Dark Theme Colors ────────────────────────────────────────
static class Theme
{
    public static readonly Color BgDark      = Color.FromArgb(18, 18, 24);
    public static readonly Color BgPanel     = Color.FromArgb(26, 26, 36);
    public static readonly Color BgInput     = Color.FromArgb(34, 34, 46);
    public static readonly Color Accent      = Color.FromArgb(99, 102, 241);  // indigo
    public static readonly Color AccentHover = Color.FromArgb(129, 132, 255);
    public static readonly Color Green       = Color.FromArgb(52, 211, 153);
    public static readonly Color Red         = Color.FromArgb(248, 113, 113);
    public static readonly Color Yellow      = Color.FromArgb(251, 191, 36);
    public static readonly Color TextPrimary = Color.FromArgb(237, 237, 245);
    public static readonly Color TextMuted   = Color.FromArgb(140, 140, 160);
    public static readonly Color Border      = Color.FromArgb(50, 50, 65);
}

// ─── Rounded Button ───────────────────────────────────────────
class RoundButton : Button
{
    public int Radius = 8;
    public Color HoverColor = Theme.AccentHover;
    private bool hovering;

    public RoundButton()
    {
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        BackColor = Theme.Accent;
        ForeColor = Color.White;
        Font = new Font("Segoe UI", 9f, FontStyle.Bold);
        Cursor = Cursors.Hand;
        SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.UserPaint | ControlStyles.DoubleBuffer, true);
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
        var rect = new Rectangle(0, 0, Width - 1, Height - 1);
        var path = RoundedRect(rect, Radius);

        using (var brush = new SolidBrush(hovering ? HoverColor : BackColor))
            e.Graphics.FillPath(brush, path);

        TextRenderer.DrawText(e.Graphics, Text, Font, rect, ForeColor,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
    }

    protected override void OnMouseEnter(EventArgs e) { hovering = true; Invalidate(); base.OnMouseEnter(e); }
    protected override void OnMouseLeave(EventArgs e) { hovering = false; Invalidate(); base.OnMouseLeave(e); }

    static GraphicsPath RoundedRect(Rectangle r, int rad)
    {
        var p = new GraphicsPath();
        int d = rad * 2;
        p.AddArc(r.X, r.Y, d, d, 180, 90);
        p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
        p.CloseFigure();
        return p;
    }
}

// ─── Main Form ────────────────────────────────────────────────
class MainForm : Form
{
    ListView procList;
    TextBox searchBox;
    TextBox dllPathBox;
    ComboBox methodBox;
    RichTextBox logBox;
    RoundButton btnRefresh, btnBrowse, btnInject;
    Timer refreshTimer;

    public MainForm()
    {
        Text = "DLL Injector";
        Size = new Size(820, 640);
        MinimumSize = new Size(700, 500);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Theme.BgDark;
        ForeColor = Theme.TextPrimary;
        Font = new Font("Segoe UI", 9.5f);
        DoubleBuffered = true;
        FormBorderStyle = FormBorderStyle.Sizable;

        BuildUI();
        RefreshProcesses();
    }

    void BuildUI()
    {
        // ── Title bar area ──
        var titleLabel = new Label
        {
            Text = "💉  DLL Injector",
            Font = new Font("Segoe UI", 15f, FontStyle.Bold),
            ForeColor = Theme.TextPrimary,
            AutoSize = true,
            Location = new Point(20, 12)
        };
        Controls.Add(titleLabel);

        // ── Search box ──
        var searchLabel = new Label { Text = "Search Process:", ForeColor = Theme.TextMuted, Location = new Point(20, 52), AutoSize = true };
        Controls.Add(searchLabel);

        searchBox = new TextBox
        {
            Location = new Point(140, 49),
            Size = new Size(220, 26),
            BackColor = Theme.BgInput,
            ForeColor = Theme.TextPrimary,
            BorderStyle = BorderStyle.FixedSingle,
            Font = new Font("Segoe UI", 9.5f)
        };
        searchBox.TextChanged += (s, e) => FilterProcesses();
        Controls.Add(searchBox);

        // ── Refresh button ──
        btnRefresh = new RoundButton { Text = "⟳ Refresh", Location = new Point(375, 47), Size = new Size(100, 28), Radius = 6 };
        btnRefresh.BackColor = Theme.BgInput;
        btnRefresh.HoverColor = Theme.Border;
        btnRefresh.Click += (s, e) => RefreshProcesses();
        Controls.Add(btnRefresh);

        // ── Process list ──
        procList = new ListView
        {
            Location = new Point(20, 82),
            Size = new Size(760, 280),
            View = View.Details,
            FullRowSelect = true,
            GridLines = false,
            MultiSelect = false,
            BackColor = Theme.BgPanel,
            ForeColor = Theme.TextPrimary,
            BorderStyle = BorderStyle.None,
            Font = new Font("Segoe UI", 9f),
            HeaderStyle = ColumnHeaderStyle.Nonclickable
        };
        procList.Columns.Add("PID", 70);
        procList.Columns.Add("Process Name", 200);
        procList.Columns.Add("Window Title", 320);
        procList.Columns.Add("Arch", 60);
        procList.Columns.Add("Memory", 110);
        procList.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
        Controls.Add(procList);

        // ── DLL path row ──
        int y2 = 374;
        var dllLabel = new Label { Text = "DLL Path:", ForeColor = Theme.TextMuted, Location = new Point(20, y2 + 4), AutoSize = true };
        Controls.Add(dllLabel);

        dllPathBox = new TextBox
        {
            Location = new Point(100, y2),
            Size = new Size(540, 26),
            BackColor = Theme.BgInput,
            ForeColor = Theme.TextPrimary,
            BorderStyle = BorderStyle.FixedSingle,
            Font = new Font("Segoe UI", 9.5f),
            AllowDrop = true
        };
        dllPathBox.DragEnter += (s, e) => { if (e.Data.GetDataPresent(DataFormats.FileDrop)) e.Effect = DragDropEffects.Copy; };
        dllPathBox.DragDrop += (s, e) => { var f = (string[])e.Data.GetData(DataFormats.FileDrop); if (f.Length > 0) dllPathBox.Text = f[0]; };
        dllPathBox.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
        Controls.Add(dllPathBox);

        btnBrowse = new RoundButton { Text = "Browse...", Location = new Point(650, y2 - 1), Size = new Size(90, 28), Radius = 6 };
        btnBrowse.BackColor = Theme.BgInput;
        btnBrowse.HoverColor = Theme.Border;
        btnBrowse.Anchor = AnchorStyles.Right | AnchorStyles.Bottom;
        btnBrowse.Click += (s, e) =>
        {
            var dlg = new OpenFileDialog { Filter = "DLL Files|*.dll|All Files|*.*", Title = "Select DLL" };
            if (dlg.ShowDialog() == DialogResult.OK) dllPathBox.Text = dlg.FileName;
        };
        Controls.Add(btnBrowse);

        // ── Method + Inject row ──
        int y3 = 412;
        var methLabel = new Label { Text = "Method:", ForeColor = Theme.TextMuted, Location = new Point(20, y3 + 4), AutoSize = true };
        Controls.Add(methLabel);

        methodBox = new ComboBox
        {
            Location = new Point(100, y3),
            Size = new Size(220, 26),
            DropDownStyle = ComboBoxStyle.DropDownList,
            BackColor = Theme.BgInput,
            ForeColor = Theme.TextPrimary,
            FlatStyle = FlatStyle.Flat,
            Font = new Font("Segoe UI", 9.5f)
        };
        methodBox.Items.AddRange(new object[] { "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC" });
        methodBox.SelectedIndex = 0;
        methodBox.Anchor = AnchorStyles.Left | AnchorStyles.Bottom;
        Controls.Add(methodBox);

        btnInject = new RoundButton { Text = "INJECT", Location = new Point(650, y3 - 1), Size = new Size(90, 30), Radius = 6 };
        btnInject.Font = new Font("Segoe UI", 10f, FontStyle.Bold);
        btnInject.Anchor = AnchorStyles.Right | AnchorStyles.Bottom;
        btnInject.Click += BtnInject_Click;
        Controls.Add(btnInject);

        // ── Log area ──
        int y4 = 452;
        logBox = new RichTextBox
        {
            Location = new Point(20, y4),
            Size = new Size(760, 130),
            BackColor = Theme.BgPanel,
            ForeColor = Theme.TextMuted,
            BorderStyle = BorderStyle.None,
            ReadOnly = true,
            Font = new Font("Consolas", 9f),
            ScrollBars = RichTextBoxScrollBars.Vertical
        };
        logBox.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom;
        Controls.Add(logBox);

        Log("Ready. Select a process and DLL, then click INJECT.", Theme.TextMuted);
    }

    void Log(string msg, Color color)
    {
        string ts = DateTime.Now.ToString("HH:mm:ss");
        logBox.SelectionStart = logBox.TextLength;
        logBox.SelectionColor = Theme.TextMuted;
        logBox.AppendText("[" + ts + "] ");
        logBox.SelectionStart = logBox.TextLength;
        logBox.SelectionColor = color;
        logBox.AppendText(msg + "\n");
        logBox.ScrollToCaret();
    }

    // ── Process list ──────────────────────────────────────────
    List<ListViewItem> allItems = new List<ListViewItem>();

    void RefreshProcesses()
    {
        procList.Items.Clear();
        allItems.Clear();

        Process[] procs = Process.GetProcesses();
        Array.Sort(procs, (a, b) => string.Compare(a.ProcessName, b.ProcessName, true));

        foreach (var p in procs)
        {
            try
            {
                string arch = "x64";
                try
                {
                    bool wow;
                    if (Native.IsWow64Process(p.Handle, out wow) && wow) arch = "x86";
                }
                catch { arch = "??"; }

                string mem = "";
                try { mem = (p.WorkingSet64 / 1024 / 1024) + " MB"; } catch { }

                string title = "";
                try { title = p.MainWindowTitle; } catch { }

                var item = new ListViewItem(new string[] { p.Id.ToString(), p.ProcessName, title, arch, mem });
                item.Tag = p.Id;
                allItems.Add(item);
            }
            catch { }
        }

        FilterProcesses();
        Log("Process list refreshed (" + allItems.Count + " processes).", Theme.TextMuted);
    }

    void FilterProcesses()
    {
        string filter = searchBox.Text.Trim().ToLower();
        procList.BeginUpdate();
        procList.Items.Clear();

        foreach (var item in allItems)
        {
            if (string.IsNullOrEmpty(filter) ||
                item.SubItems[1].Text.ToLower().Contains(filter) ||
                item.SubItems[0].Text.Contains(filter) ||
                item.SubItems[2].Text.ToLower().Contains(filter))
            {
                procList.Items.Add(item);
            }
        }
        procList.EndUpdate();
    }

    // ── Inject ────────────────────────────────────────────────
    void BtnInject_Click(object sender, EventArgs e)
    {
        if (procList.SelectedItems.Count == 0)
        {
            Log("No process selected.", Theme.Yellow);
            return;
        }

        string dllPath = dllPathBox.Text.Trim();
        if (string.IsNullOrEmpty(dllPath))
        {
            Log("No DLL path specified.", Theme.Yellow);
            return;
        }

        int pid = (int)procList.SelectedItems[0].Tag;
        string procName = procList.SelectedItems[0].SubItems[1].Text;
        InjectionMethod method = (InjectionMethod)methodBox.SelectedIndex;

        Log("Injecting into " + procName + " (PID " + pid + ") via " + method + "...", Theme.Accent);

        string result = InjectionEngine.Inject(pid, dllPath, method);

        if (result == null)
            Log("Injection successful!", Theme.Green);
        else
            Log("FAILED: " + result, Theme.Red);
    }
}

// ─── Entry Point ──────────────────────────────────────────────
static class Program
{
    [STAThread]
    static void Main()
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new MainForm());
    }
}
