//go:build darwin

#import <Cocoa/Cocoa.h>
#import <WebKit/WebKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#include "cocoa_darwin.h"

extern void goOnSystemWake(void);
extern void goOnAppWillTerminate(void);
extern void goOnPanicPause(void);

@interface VaultNetWebView : WKWebView
@property (nonatomic, strong) NSEvent *lastMouseDownEvent;
@end

@implementation VaultNetWebView
- (void)mouseDown:(NSEvent *)event {
    self.lastMouseDownEvent = event;
    [super mouseDown:event];
}
@end

@interface VaultNetDragBarView : NSView
@end

@implementation VaultNetDragBarView
- (BOOL)mouseDownCanMoveWindow {
    return YES;
}
- (void)mouseDown:(NSEvent *)event {
    if (event.clickCount == 2) {
        [self.window performZoom:nil];
        return;
    }
    [self.window performWindowDragWithEvent:event];
}
@end

@interface VaultNetBridge : NSObject <WKScriptMessageHandler, WKUIDelegate, NSWindowDelegate, NSPopoverDelegate, NSApplicationDelegate>
@property (nonatomic, strong) NSWindow *mainWindow;
@property (nonatomic, strong) VaultNetWebView *mainWebView;
@property (nonatomic, strong) WKWebView *popoverWebView;
@property (nonatomic, strong) NSStatusItem *statusItem;
@property (nonatomic, strong) NSPopover *popover;
@property (nonatomic, copy) NSString *mainURLString;
@property (nonatomic, copy) NSString *menubarURLString;
- (void)showMainWindow;
- (void)notifyWebView:(WKWebView *)wv visible:(BOOL)visible;
@end

@implementation VaultNetBridge

- (void)applicationDidFinishLaunching:(NSNotification *)notification {
    [NSApp setAppearance:[NSAppearance appearanceNamed:NSAppearanceNameDarkAqua]];

    // 1. Setup standard macOS Menubar (App + Edit + View + Window)
    [self setupApplicationMenus];

    // 2. Main Desktop Window — frameless Nixtio Light/Dark canvas
    NSRect frame = NSMakeRect(0, 0, 1340, 860);
    NSWindowStyleMask style = NSWindowStyleMaskTitled |
                              NSWindowStyleMaskClosable |
                              NSWindowStyleMaskMiniaturizable |
                              NSWindowStyleMaskResizable |
                              NSWindowStyleMaskFullSizeContentView;

    self.mainWindow = [[NSWindow alloc] initWithContentRect:frame
                                                  styleMask:style
                                                    backing:NSBackingStoreBuffered
                                                      defer:NO];
    [self.mainWindow setTitle:@""];
    [self.mainWindow setTitleVisibility:NSWindowTitleHidden];
    [self.mainWindow setTitlebarAppearsTransparent:YES];
    [self.mainWindow setMovableByWindowBackground:NO];
    [self.mainWindow setOpaque:YES];
    [self.mainWindow setBackgroundColor:[NSColor blackColor]];
    [self.mainWindow setMinSize:NSMakeSize(960, 640)];
    [self.mainWindow setDelegate:self];
    [self.mainWindow center];

    NSView *contentView = [self.mainWindow contentView];
    NSRect bounds = [contentView bounds];

    WKWebViewConfiguration *cfg = [[WKWebViewConfiguration alloc] init];
    [cfg.userContentController addScriptMessageHandler:self name:@"vaultnet"];
    NSString *desktopLockdownJS =
        @"document.documentElement.dataset.nativeMacos='1';"
         "window.addEventListener('contextmenu',function(e){"
         "  if(!e.target||!e.target.closest('input,textarea,pre,code,[data-selectable]')){e.preventDefault();}"
         "},true);";
    WKUserScript *nativeFlag = [[WKUserScript alloc] initWithSource:desktopLockdownJS
                                                      injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                                                   forMainFrameOnly:YES];
    [cfg.userContentController addUserScript:nativeFlag];

    self.mainWebView = [[VaultNetWebView alloc] initWithFrame:bounds configuration:cfg];
    [self.mainWebView setAutoresizingMask:(NSViewWidthSizable | NSViewHeightSizable)];
    [self.mainWebView setUIDelegate:self];
    [self.mainWebView setAllowsMagnification:NO];
    [self.mainWebView setValue:@(NO) forKey:@"drawsBackground"];

    [contentView addSubview:self.mainWebView];

    // Thin 10px top-rim native drag strip (sits above 54px header buttons while JS handles full-header whitespace drag)
    CGFloat dragHeight = 10.0;
    CGFloat trafficClearance = 82.0;
    NSRect dragRect = NSMakeRect(trafficClearance,
                                 bounds.size.height - dragHeight,
                                 bounds.size.width - trafficClearance,
                                 dragHeight);
    VaultNetDragBarView *dragBar = [[VaultNetDragBarView alloc] initWithFrame:dragRect];
    [dragBar setAutoresizingMask:(NSViewWidthSizable | NSViewMinYMargin)];
    [contentView addSubview:dragBar positioned:NSWindowAbove relativeTo:self.mainWebView];

    NSURL *url = [NSURL URLWithString:self.mainURLString];
    [self.mainWebView loadRequest:[NSURLRequest requestWithURL:url]];

    // 3. macOS Menu Bar Status Item + Native NSPopover HUD (320x430)
    [self setupStatusBarPopover];

    // 4. Subscribe to macOS Sleep / Wake hardware events -> fail-closed lease re-check
    [[[NSWorkspace sharedWorkspace] notificationCenter] addObserver:self
                                                           selector:@selector(handleSystemWake:)
                                                               name:NSWorkspaceDidWakeNotification
                                                             object:nil];

    [self showMainWindow];
}

- (NSImage *)buildVaultNetMenuBarIconConnected:(BOOL)connected {
    NSSize sz = NSMakeSize(18, 18);
    NSImage *img = [NSImage imageWithSize:sz flipped:NO drawingHandler:^BOOL(NSRect dstRect) {
        NSColor *wingColor = connected
            ? [NSColor colorWithSRGBRed:0.188 green:0.820 blue:0.345 alpha:1.0] // vivid macOS Emerald #30D158
            : [NSColor blackColor];
        NSColor *nodeColor = connected
            ? [NSColor colorWithSRGBRed:0.360 green:0.980 blue:0.600 alpha:1.0] // bright mint glow #5CFA99
            : [NSColor blackColor];

        [wingColor setFill];

        // Bold, crisp VaultNet "V" prism monogram
        NSBezierPath *leftWing = [NSBezierPath bezierPath];
        [leftWing moveToPoint:NSMakePoint(2.2, 14.4)];
        [leftWing lineToPoint:NSMakePoint(5.4, 14.4)];
        [leftWing lineToPoint:NSMakePoint(9.0, 5.2)];
        [leftWing lineToPoint:NSMakePoint(9.0, 2.2)];
        [leftWing lineToPoint:NSMakePoint(7.6, 2.2)];
        [leftWing closePath];
        [leftWing fill];

        NSBezierPath *rightWing = [NSBezierPath bezierPath];
        [rightWing moveToPoint:NSMakePoint(15.8, 14.4)];
        [rightWing lineToPoint:NSMakePoint(12.6, 14.4)];
        [rightWing lineToPoint:NSMakePoint(9.0, 5.2)];
        [rightWing lineToPoint:NSMakePoint(9.0, 2.2)];
        [rightWing lineToPoint:NSMakePoint(10.4, 2.2)];
        [rightWing closePath];
        [rightWing fill];

        [nodeColor setFill];
        NSBezierPath *node = [NSBezierPath bezierPath];
        [node moveToPoint:NSMakePoint(9.0, 15.6)];
        [node lineToPoint:NSMakePoint(11.1, 13.5)];
        [node lineToPoint:NSMakePoint(9.0, 11.4)];
        [node lineToPoint:NSMakePoint(6.9, 13.5)];
        [node closePath];
        [node fill];

        return YES;
    }];
    // Monochrome template when idle; vivid emerald green when VPN is active!
    [img setTemplate:!connected];
    return img;
}

- (void)setupStatusBarPopover {
    self.statusItem = [[NSStatusBar systemStatusBar] statusItemWithLength:NSVariableStatusItemLength];
    NSStatusBarButton *btn = self.statusItem.button;
    if (btn) {
        btn.image = [self buildVaultNetMenuBarIconConnected:NO];
        btn.imagePosition = NSImageOnly;
        btn.toolTip = @"VaultNet";
        btn.target = self;
        btn.action = @selector(handleStatusItemClick:);
        [btn sendActionOn:(NSEventMaskLeftMouseUp | NSEventMaskRightMouseUp)];
    }

    WKWebViewConfiguration *popCfg = [[WKWebViewConfiguration alloc] init];
    [popCfg.userContentController addScriptMessageHandler:self name:@"vaultnet"];
    WKUserScript *popHiddenInit = [[WKUserScript alloc] initWithSource:@"window.__vaultnetInitialVisible=false;document.documentElement.dataset.nativeMacos='1';"
                                                         injectionTime:WKUserScriptInjectionTimeAtDocumentStart
                                                      forMainFrameOnly:YES];
    [popCfg.userContentController addUserScript:popHiddenInit];
    self.popoverWebView = [[WKWebView alloc] initWithFrame:NSMakeRect(0, 0, 320, 310) configuration:popCfg];
    [self.popoverWebView setUIDelegate:self];
    [self.popoverWebView setValue:@(NO) forKey:@"drawsBackground"];
    self.popoverWebView.translatesAutoresizingMaskIntoConstraints = NO;

    NSView *container = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, 320, 310)];
    [container addSubview:self.popoverWebView];
    [NSLayoutConstraint activateConstraints:@[
        [self.popoverWebView.topAnchor constraintEqualToAnchor:container.topAnchor],
        [self.popoverWebView.bottomAnchor constraintEqualToAnchor:container.bottomAnchor],
        [self.popoverWebView.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [self.popoverWebView.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
    ]];

    NSViewController *vc = [[NSViewController alloc] init];
    vc.view = container;

    self.popover = [[NSPopover alloc] init];
    self.popover.contentSize = NSMakeSize(320, 310);
    self.popover.behavior = NSPopoverBehaviorTransient;
    self.popover.animates = YES;
    self.popover.delegate = self;
    self.popover.contentViewController = vc;

    NSURL *mURL = [NSURL URLWithString:self.menubarURLString];
    [self.popoverWebView loadRequest:[NSURLRequest requestWithURL:mURL]];
}

- (void)handleStatusItemClick:(id)sender {
    NSEvent *ev = [NSApp currentEvent];
    if (ev.type == NSEventTypeRightMouseUp || (ev.modifierFlags & NSEventModifierFlagControl)) {
        NSMenu *menu = [[NSMenu alloc] initWithTitle:@"VaultNet"];
        NSMenuItem *openItem = [[NSMenuItem alloc] initWithTitle:@"Open VaultNet Window" action:@selector(showMainWindow) keyEquivalent:@""];
        openItem.target = self;
        [menu addItem:openItem];

        NSMenuItem *panicItem = [[NSMenuItem alloc] initWithTitle:@"Panic Pause All Safeboxes" action:@selector(triggerPanicPause) keyEquivalent:@""];
        panicItem.target = self;
        [menu addItem:panicItem];

        [menu addItem:[NSMenuItem separatorItem]];
        [menu addItemWithTitle:@"Quit VaultNet" action:@selector(terminate:) keyEquivalent:@"q"];
        if (self.statusItem.button) {
            [menu popUpMenuPositioningItem:nil
                                atLocation:NSMakePoint(0, self.statusItem.button.bounds.size.height + 4)
                                    inView:self.statusItem.button];
        }
        return;
    }

    if (self.popover.isShown) {
        [self.popover performClose:sender];
    } else if (self.statusItem.button) {
        // Refresh state in-place WITHOUT reloading WKWebView (eliminates purple/loading flash!)
        [self.popoverWebView evaluateJavaScript:@"window.dispatchEvent(new Event('vaultnet:refresh'))" completionHandler:nil];
        [self.popover showRelativeToRect:self.statusItem.button.bounds
                                  ofView:self.statusItem.button
                           preferredEdge:NSRectEdgeMinY];
    }
}

- (void)notifyWebView:(WKWebView *)wv visible:(BOOL)visible {
    if (!wv) return;
    NSString *js = visible
        ? @"window.dispatchEvent(new CustomEvent('vaultnet:visibility',{detail:{visible:true}}));"
        : @"window.dispatchEvent(new CustomEvent('vaultnet:visibility',{detail:{visible:false}}));";
    [wv evaluateJavaScript:js completionHandler:nil];
}

- (void)popoverWillShow:(NSNotification *)notification {
    [self notifyWebView:self.popoverWebView visible:YES];
}

- (void)popoverDidClose:(NSNotification *)notification {
    [self notifyWebView:self.popoverWebView visible:NO];
}

- (void)triggerPanicPause {
    goOnPanicPause();
}

- (void)showMainWindow {
    if (self.popover.isShown) {
        [self.popover performClose:nil];
    }
    [self.mainWindow makeKeyAndOrderFront:nil];
    [NSApp activateIgnoringOtherApps:YES];
    [self notifyWebView:self.mainWebView visible:YES];
}

// Hide window on close so Safeboxes and VPN tunnels keep running in background
- (BOOL)windowShouldClose:(NSWindow *)sender {
    if (sender == self.mainWindow) {
        [self notifyWebView:self.mainWebView visible:NO];
        [self.mainWindow orderOut:nil];
        return NO;
    }
    return YES;
}

- (void)windowDidMiniaturize:(NSNotification *)notification {
    [self notifyWebView:self.mainWebView visible:NO];
}

- (void)windowDidDeminiaturize:(NSNotification *)notification {
    [self notifyWebView:self.mainWebView visible:YES];
}

- (BOOL)applicationShouldHandleReopen:(NSApplication *)theApplication hasVisibleWindows:(BOOL)flag {
    if (!flag) {
        [self showMainWindow];
    }
    return YES;
}

- (void)applicationWillTerminate:(NSNotification *)notification {
    goOnAppWillTerminate();
}

- (void)handleSystemWake:(NSNotification *)note {
    goOnSystemWake();
}

// Bridge messages from JS (`window.webkit.messageHandlers.vaultnet.postMessage(...)`)
- (void)userContentController:(WKUserContentController *)userContentController
      didReceiveScriptMessage:(WKScriptMessage *)message {
    if ([message.body isKindOfClass:[NSString class]]) {
        NSString *cmd = (NSString *)message.body;
        if ([cmd isEqualToString:@"showMain"]) {
            [self showMainWindow];
        } else if ([cmd isEqualToString:@"openCageTerminal"]) {
            NSURL *trustedURL = [NSURL URLWithString:self.mainURLString];
            NSURL *frameURL = message.frameInfo.request.URL;
            if (message.webView == self.mainWebView && message.frameInfo.isMainFrame &&
                [frameURL isEqual:trustedURL]) {
                NSWorkspace *workspace = [NSWorkspace sharedWorkspace];
                NSURL *terminal = [workspace URLForApplicationWithBundleIdentifier:@"com.apple.Terminal"];
                if (terminal) {
                    [workspace openApplicationAtURL:terminal
                                     configuration:[NSWorkspaceOpenConfiguration configuration]
                                 completionHandler:nil];
                }
            }
        } else if ([cmd isEqualToString:@"panicPause"]) {
            goOnPanicPause();
        } else if ([cmd isEqualToString:@"startDrag"]) {
            if (self.mainWebView.lastMouseDownEvent) {
                [self.mainWindow performWindowDragWithEvent:self.mainWebView.lastMouseDownEvent];
            }
        } else if ([cmd isEqualToString:@"zoomWindow"]) {
            [self.mainWindow performZoom:nil];
        } else if ([cmd hasPrefix:@"resizePopover:"]) {
            CGFloat h = [[cmd substringFromIndex:14] doubleValue];
            if (h < 180) h = 180;
            if (h > 480) h = 480;
            dispatch_async(dispatch_get_main_queue(), ^{
                self.popover.contentSize = NSMakeSize(320, h);
            });
        } else if ([cmd isEqualToString:@"status:connected"]) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (self.statusItem.button) {
                    self.statusItem.button.image = [self buildVaultNetMenuBarIconConnected:YES];
                }
            });
        } else if ([cmd isEqualToString:@"status:disconnected"]) {
            dispatch_async(dispatch_get_main_queue(), ^{
                if (self.statusItem.button) {
                    self.statusItem.button.image = [self buildVaultNetMenuBarIconConnected:NO];
                }
            });
        } else if ([cmd isEqualToString:@"theme:light"]) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [NSApp setAppearance:[NSAppearance appearanceNamed:NSAppearanceNameAqua]];
                [self.mainWindow setBackgroundColor:[NSColor colorWithSRGBRed:0.957 green:0.961 blue:0.949 alpha:1.0]];
            });
        } else if ([cmd isEqualToString:@"theme:dark"]) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [NSApp setAppearance:[NSAppearance appearanceNamed:NSAppearanceNameDarkAqua]];
                [self.mainWindow setBackgroundColor:[NSColor blackColor]];
            });
        }
    }
}

// Native file upload picker for <input type="file"> (EXIF Cleaner, config files)
- (void)webView:(WKWebView *)webView
runOpenPanelWithParameters:(WKOpenPanelParameters *)parameters
  initiatedByFrame:(WKFrameInfo *)frame
 completionHandler:(void (^)(NSArray<NSURL *> * _Nullable))completionHandler {
    NSOpenPanel *panel = [NSOpenPanel openPanel];
    panel.canChooseFiles = YES;
    panel.canChooseDirectories = NO;
    panel.allowsMultipleSelection = parameters.allowsMultipleSelection;
    [panel beginSheetModalForWindow:self.mainWindow completionHandler:^(NSModalResponse result) {
        if (result == NSModalResponseOK) {
            completionHandler(panel.URLs);
        } else {
            completionHandler(nil);
        }
    }];
}

// Native macOS alert/confirm sheets so JS alert()/confirm() never silently return false in WKWebView
- (void)webView:(WKWebView *)webView
runJavaScriptAlertPanelWithMessage:(NSString *)message
  initiatedByFrame:(WKFrameInfo *)frame
 completionHandler:(void (^)(void))completionHandler {
    NSAlert *alert = [[NSAlert alloc] init];
    alert.alertStyle = NSAlertStyleInformational;
    alert.messageText = @"VaultNet";
    alert.informativeText = message ?: @"";
    [alert addButtonWithTitle:@"OK"];
    NSWindow *hostWindow = webView.window ?: self.mainWindow;
    if (hostWindow && hostWindow.isVisible) {
        [alert beginSheetModalForWindow:hostWindow completionHandler:^(__unused NSModalResponse resp) {
            completionHandler();
        }];
    } else {
        [alert runModal];
        completionHandler();
    }
}

- (void)webView:(WKWebView *)webView
runJavaScriptConfirmPanelWithMessage:(NSString *)message
  initiatedByFrame:(WKFrameInfo *)frame
 completionHandler:(void (^)(BOOL result))completionHandler {
    NSAlert *alert = [[NSAlert alloc] init];
    alert.alertStyle = NSAlertStyleWarning;
    alert.messageText = @"VaultNet";
    alert.informativeText = message ?: @"";
    [alert addButtonWithTitle:@"Confirm"];
    [alert addButtonWithTitle:@"Cancel"];
    NSWindow *hostWindow = webView.window ?: self.mainWindow;
    if (hostWindow && hostWindow.isVisible) {
        [alert beginSheetModalForWindow:hostWindow completionHandler:^(NSModalResponse resp) {
            completionHandler(resp == NSAlertFirstButtonReturn);
        }];
    } else {
        NSModalResponse resp = [alert runModal];
        completionHandler(resp == NSAlertFirstButtonReturn);
    }
}

- (void)reloadWebView:(id)sender {
    [self.mainWebView reload];
}

- (void)dispatchAppCommand:(NSMenuItem *)sender {
    NSString *action = sender.representedObject;
    if (!action) return;
    [self showMainWindow];
    NSString *js = [NSString stringWithFormat:@"window.dispatchEvent(new CustomEvent('vaultnet:menu',{detail:'%@'}));", action];
    [self.mainWebView evaluateJavaScript:js completionHandler:nil];
}

- (void)setupApplicationMenus {
    NSMenu *menubar = [[NSMenu alloc] init];

    // App menu
    NSMenuItem *appMenuItem = [[NSMenuItem alloc] init];
    [menubar addItem:appMenuItem];
    NSMenu *appMenu = [[NSMenu alloc] init];
    [appMenu addItemWithTitle:@"About VaultNet" action:@selector(orderFrontStandardAboutPanel:) keyEquivalent:@""];
    [appMenu addItem:[NSMenuItem separatorItem]];
    NSMenuItem *prefsItem = [[NSMenuItem alloc] initWithTitle:@"Settings…" action:@selector(dispatchAppCommand:) keyEquivalent:@","];
    prefsItem.target = self;
    prefsItem.representedObject = @"tab:settings";
    [appMenu addItem:prefsItem];
    [appMenu addItem:[NSMenuItem separatorItem]];
    [appMenu addItemWithTitle:@"Hide VaultNet" action:@selector(hide:) keyEquivalent:@"h"];
    [appMenu addItem:[NSMenuItem separatorItem]];
    [appMenu addItemWithTitle:@"Quit VaultNet" action:@selector(terminate:) keyEquivalent:@"q"];
    [appMenuItem setSubmenu:appMenu];

    // Edit menu (required for Cmd+C / Cmd+V / Cmd+X / Cmd+A / Cmd+Z)
    NSMenuItem *editMenuItem = [[NSMenuItem alloc] init];
    [menubar addItem:editMenuItem];
    NSMenu *editMenu = [[NSMenu alloc] initWithTitle:@"Edit"];
    [editMenu addItemWithTitle:@"Undo" action:NSSelectorFromString(@"undo:") keyEquivalent:@"z"];
    [editMenu addItemWithTitle:@"Redo" action:NSSelectorFromString(@"redo:") keyEquivalent:@"Z"];
    [editMenu addItem:[NSMenuItem separatorItem]];
    [editMenu addItemWithTitle:@"Cut" action:@selector(cut:) keyEquivalent:@"x"];
    [editMenu addItemWithTitle:@"Copy" action:@selector(copy:) keyEquivalent:@"c"];
    [editMenu addItemWithTitle:@"Paste" action:@selector(paste:) keyEquivalent:@"v"];
    [editMenu addItemWithTitle:@"Select All" action:@selector(selectAll:) keyEquivalent:@"a"];
    [editMenuItem setSubmenu:editMenu];

    // View menu (Native desktop shortcuts: Cmd+K, Cmd+1..6)
    NSMenuItem *viewMenuItem = [[NSMenuItem alloc] init];
    [menubar addItem:viewMenuItem];
    NSMenu *viewMenu = [[NSMenu alloc] initWithTitle:@"View"];
    NSMenuItem *cmdKItem = [[NSMenuItem alloc] initWithTitle:@"Command Palette…" action:@selector(dispatchAppCommand:) keyEquivalent:@"k"];
    cmdKItem.target = self;
    cmdKItem.representedObject = @"palette";
    [viewMenu addItem:cmdKItem];
    [viewMenu addItem:[NSMenuItem separatorItem]];

    NSArray *tabs = @[
        @[@"Overview", @"1", @"tab:deck"],
        @[@"Subscriptions & Nodes", @"2", @"tab:aggregator"],
        @[@"Routing Rules", @"3", @"tab:routing"],
        @[@"Diagnostics", @"4", @"tab:tests"],
        @[@"Cages & Safeboxes", @"5", @"tab:safeboxes"],
        @[@"VPS & Tools", @"6", @"tab:setup"],
        @[@"Settings", @"7", @"tab:settings"],
    ];
    for (NSArray *row in tabs) {
        NSMenuItem *it = [[NSMenuItem alloc] initWithTitle:row[0] action:@selector(dispatchAppCommand:) keyEquivalent:row[1]];
        it.target = self;
        it.representedObject = row[2];
        [viewMenu addItem:it];
    }
    [viewMenuItem setSubmenu:viewMenu];

    // Window menu
    NSMenuItem *winMenuItem = [[NSMenuItem alloc] init];
    [menubar addItem:winMenuItem];
    NSMenu *winMenu = [[NSMenu alloc] initWithTitle:@"Window"];
    [winMenu addItemWithTitle:@"Minimize" action:@selector(performMiniaturize:) keyEquivalent:@"m"];
    [winMenu addItemWithTitle:@"Close to Menu Bar" action:@selector(performClose:) keyEquivalent:@"w"];
    [winMenuItem setSubmenu:winMenu];

    [NSApp setMainMenu:menubar];
}

@end

static VaultNetBridge *gBridge = nil;

int ActivateExistingVaultNetApp(void) {
    @autoreleasepool {
        NSString *bundleID = [[NSBundle mainBundle] bundleIdentifier];
        if (!bundleID || bundleID.length == 0) {
            bundleID = @"com.vaultnet.app";
        }
        pid_t myPID = [[NSProcessInfo processInfo] processIdentifier];
        NSArray<NSRunningApplication *> *apps = [NSRunningApplication runningApplicationsWithBundleIdentifier:bundleID];
        for (NSRunningApplication *app in apps) {
            if (app.processIdentifier != myPID) {
                if (@available(macOS 14.0, *)) {
                    [app activateWithOptions:0];
                } else {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
                    [app activateWithOptions:NSApplicationActivateIgnoringOtherApps];
#pragma clang diagnostic pop
                }
                return 1;
            }
        }
        return 0;
    }
}

void RunMacOSApp(const char *mainURL, const char *menubarURL) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];

        gBridge = [[VaultNetBridge alloc] init];
        gBridge.mainURLString = [NSString stringWithUTF8String:mainURL];
        gBridge.menubarURLString = [NSString stringWithUTF8String:menubarURL];
        [NSApp setDelegate:gBridge];
        [NSApp run];
    }
}
