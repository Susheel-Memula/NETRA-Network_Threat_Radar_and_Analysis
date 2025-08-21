import os

def main():
    # Avoid prompting when Flask's reloader is active
    if os.environ.get('WERKZEUG_RUN_MAIN') != 'true':
        print('Select Mode:')
        print('1. System Network Monitoring (Host-Based)')
        print('2. Run Dashboard')
        mode = input('Enter mode number (1 or 2): ')

        if mode == '1':
            import capture.host_capture as host_capture
            print('Starting Host-Based Packet Capture...')
            host_capture.start_capture()
        elif mode == '2':
            from dashboard.app import run_flask_app
            print('Starting Dashboard...')
            run_flask_app()
        else:
            print('Invalid selection.')
    else:
        # This run is Flask reloader: just start the server silently
        from dashboard.app import run_flask_app
        run_flask_app()

if __name__ == '__main__':
    main()
