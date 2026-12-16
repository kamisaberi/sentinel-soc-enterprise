/****************************************************************************
** Meta object code from reading C++ file 'studio_backend.hpp'
**
** Created by: The Qt Meta Object Compiler version 69 (Qt 6.10.2)
**
** WARNING! All changes made in this file will be lost!
*****************************************************************************/

#include "../../../../../ui/qt6_command_center/include/studio/studio_backend.hpp"
#include <QtCore/qmetatype.h>

#include <QtCore/qtmochelpers.h>

#include <memory>


#include <QtCore/qxptype_traits.h>
#if !defined(Q_MOC_OUTPUT_REVISION)
#error "The header file 'studio_backend.hpp' doesn't include <QObject>."
#elif Q_MOC_OUTPUT_REVISION != 69
#error "This file was generated using the moc from 6.10.2. It"
#error "cannot be used with the include files from this version of Qt."
#error "(The moc has changed too much.)"
#endif

#ifndef Q_CONSTINIT
#define Q_CONSTINIT
#endif

QT_WARNING_PUSH
QT_WARNING_DISABLE_DEPRECATED
QT_WARNING_DISABLE_GCC("-Wuseless-cast")
namespace {
struct qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t {};
} // unnamed namespace

template <> constexpr inline auto sentinel_studio::StudioBackend::qt_create_metaobjectdata<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>()
{
    namespace QMC = QtMocConstants;
    QtMocHelpers::StringRefStorage qt_stringData {
        "sentinel_studio::StudioBackend",
        "managerAddrChanged",
        "",
        "stateUpdated",
        "waveformTick",
        "copilotUpdated",
        "on60FpsTick",
        "onSlowPollTick",
        "pollManagerNow",
        "sendCopilotPrompt",
        "prompt",
        "launchForgeFinetune",
        "profile",
        "epochs",
        "managerAddr",
        "connected",
        "activeSeats",
        "licensedSeats",
        "totalIncidents",
        "compressionRatio",
        "trismUparPct",
        "trismBlocked",
        "latestOpenVinoUs",
        "latestCbfMargin",
        "latestXdpDrops",
        "fleetNodes",
        "QVariantList",
        "incidents",
        "waveformXdp",
        "waveformCbf",
        "waveformLatency",
        "forgeEpochs",
        "copilotLog",
        "statusBanner"
    };

    QtMocHelpers::UintData qt_methods {
        // Signal 'managerAddrChanged'
        QtMocHelpers::SignalData<void()>(1, 2, QMC::AccessPublic, QMetaType::Void),
        // Signal 'stateUpdated'
        QtMocHelpers::SignalData<void()>(3, 2, QMC::AccessPublic, QMetaType::Void),
        // Signal 'waveformTick'
        QtMocHelpers::SignalData<void()>(4, 2, QMC::AccessPublic, QMetaType::Void),
        // Signal 'copilotUpdated'
        QtMocHelpers::SignalData<void()>(5, 2, QMC::AccessPublic, QMetaType::Void),
        // Slot 'on60FpsTick'
        QtMocHelpers::SlotData<void()>(6, 2, QMC::AccessPrivate, QMetaType::Void),
        // Slot 'onSlowPollTick'
        QtMocHelpers::SlotData<void()>(7, 2, QMC::AccessPrivate, QMetaType::Void),
        // Method 'pollManagerNow'
        QtMocHelpers::MethodData<void()>(8, 2, QMC::AccessPublic, QMetaType::Void),
        // Method 'sendCopilotPrompt'
        QtMocHelpers::MethodData<void(const QString &)>(9, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 10 },
        }}),
        // Method 'launchForgeFinetune'
        QtMocHelpers::MethodData<void(const QString &, int)>(11, 2, QMC::AccessPublic, QMetaType::Void, {{
            { QMetaType::QString, 12 }, { QMetaType::Int, 13 },
        }}),
    };
    QtMocHelpers::UintData qt_properties {
        // property 'managerAddr'
        QtMocHelpers::PropertyData<QString>(14, QMetaType::QString, QMC::DefaultPropertyFlags | QMC::Writable | QMC::StdCppSet, 0),
        // property 'connected'
        QtMocHelpers::PropertyData<bool>(15, QMetaType::Bool, QMC::DefaultPropertyFlags, 1),
        // property 'activeSeats'
        QtMocHelpers::PropertyData<int>(16, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'licensedSeats'
        QtMocHelpers::PropertyData<int>(17, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'totalIncidents'
        QtMocHelpers::PropertyData<int>(18, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'compressionRatio'
        QtMocHelpers::PropertyData<double>(19, QMetaType::Double, QMC::DefaultPropertyFlags, 1),
        // property 'trismUparPct'
        QtMocHelpers::PropertyData<double>(20, QMetaType::Double, QMC::DefaultPropertyFlags, 1),
        // property 'trismBlocked'
        QtMocHelpers::PropertyData<int>(21, QMetaType::Int, QMC::DefaultPropertyFlags, 1),
        // property 'latestOpenVinoUs'
        QtMocHelpers::PropertyData<double>(22, QMetaType::Double, QMC::DefaultPropertyFlags, 2),
        // property 'latestCbfMargin'
        QtMocHelpers::PropertyData<double>(23, QMetaType::Double, QMC::DefaultPropertyFlags, 2),
        // property 'latestXdpDrops'
        QtMocHelpers::PropertyData<double>(24, QMetaType::Double, QMC::DefaultPropertyFlags, 2),
        // property 'fleetNodes'
        QtMocHelpers::PropertyData<QVariantList>(25, 0x80000000 | 26, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'incidents'
        QtMocHelpers::PropertyData<QVariantList>(27, 0x80000000 | 26, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'waveformXdp'
        QtMocHelpers::PropertyData<QVariantList>(28, 0x80000000 | 26, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 2),
        // property 'waveformCbf'
        QtMocHelpers::PropertyData<QVariantList>(29, 0x80000000 | 26, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 2),
        // property 'waveformLatency'
        QtMocHelpers::PropertyData<QVariantList>(30, 0x80000000 | 26, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 2),
        // property 'forgeEpochs'
        QtMocHelpers::PropertyData<QVariantList>(31, 0x80000000 | 26, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 1),
        // property 'copilotLog'
        QtMocHelpers::PropertyData<QVariantList>(32, 0x80000000 | 26, QMC::DefaultPropertyFlags | QMC::EnumOrFlag, 3),
        // property 'statusBanner'
        QtMocHelpers::PropertyData<QString>(33, QMetaType::QString, QMC::DefaultPropertyFlags, 1),
    };
    QtMocHelpers::UintData qt_enums {
    };
    return QtMocHelpers::metaObjectData<StudioBackend, qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>(QMC::MetaObjectFlag{}, qt_stringData,
            qt_methods, qt_properties, qt_enums);
}
Q_CONSTINIT const QMetaObject sentinel_studio::StudioBackend::staticMetaObject = { {
    QMetaObject::SuperData::link<QObject::staticMetaObject>(),
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>.stringdata,
    qt_staticMetaObjectStaticContent<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>.data,
    qt_static_metacall,
    nullptr,
    qt_staticMetaObjectRelocatingContent<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>.metaTypes,
    nullptr
} };

void sentinel_studio::StudioBackend::qt_static_metacall(QObject *_o, QMetaObject::Call _c, int _id, void **_a)
{
    auto *_t = static_cast<StudioBackend *>(_o);
    if (_c == QMetaObject::InvokeMetaMethod) {
        switch (_id) {
        case 0: _t->managerAddrChanged(); break;
        case 1: _t->stateUpdated(); break;
        case 2: _t->waveformTick(); break;
        case 3: _t->copilotUpdated(); break;
        case 4: _t->on60FpsTick(); break;
        case 5: _t->onSlowPollTick(); break;
        case 6: _t->pollManagerNow(); break;
        case 7: _t->sendCopilotPrompt((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1]))); break;
        case 8: _t->launchForgeFinetune((*reinterpret_cast<std::add_pointer_t<QString>>(_a[1])),(*reinterpret_cast<std::add_pointer_t<int>>(_a[2]))); break;
        default: ;
        }
    }
    if (_c == QMetaObject::IndexOfMethod) {
        if (QtMocHelpers::indexOfMethod<void (StudioBackend::*)()>(_a, &StudioBackend::managerAddrChanged, 0))
            return;
        if (QtMocHelpers::indexOfMethod<void (StudioBackend::*)()>(_a, &StudioBackend::stateUpdated, 1))
            return;
        if (QtMocHelpers::indexOfMethod<void (StudioBackend::*)()>(_a, &StudioBackend::waveformTick, 2))
            return;
        if (QtMocHelpers::indexOfMethod<void (StudioBackend::*)()>(_a, &StudioBackend::copilotUpdated, 3))
            return;
    }
    if (_c == QMetaObject::ReadProperty) {
        void *_v = _a[0];
        switch (_id) {
        case 0: *reinterpret_cast<QString*>(_v) = _t->managerAddr(); break;
        case 1: *reinterpret_cast<bool*>(_v) = _t->connected(); break;
        case 2: *reinterpret_cast<int*>(_v) = _t->activeSeats(); break;
        case 3: *reinterpret_cast<int*>(_v) = _t->licensedSeats(); break;
        case 4: *reinterpret_cast<int*>(_v) = _t->totalIncidents(); break;
        case 5: *reinterpret_cast<double*>(_v) = _t->compressionRatio(); break;
        case 6: *reinterpret_cast<double*>(_v) = _t->trismUparPct(); break;
        case 7: *reinterpret_cast<int*>(_v) = _t->trismBlocked(); break;
        case 8: *reinterpret_cast<double*>(_v) = _t->latestOpenVinoUs(); break;
        case 9: *reinterpret_cast<double*>(_v) = _t->latestCbfMargin(); break;
        case 10: *reinterpret_cast<double*>(_v) = _t->latestXdpDrops(); break;
        case 11: *reinterpret_cast<QVariantList*>(_v) = _t->fleetNodes(); break;
        case 12: *reinterpret_cast<QVariantList*>(_v) = _t->incidents(); break;
        case 13: *reinterpret_cast<QVariantList*>(_v) = _t->waveformXdp(); break;
        case 14: *reinterpret_cast<QVariantList*>(_v) = _t->waveformCbf(); break;
        case 15: *reinterpret_cast<QVariantList*>(_v) = _t->waveformLatency(); break;
        case 16: *reinterpret_cast<QVariantList*>(_v) = _t->forgeEpochs(); break;
        case 17: *reinterpret_cast<QVariantList*>(_v) = _t->copilotLog(); break;
        case 18: *reinterpret_cast<QString*>(_v) = _t->statusBanner(); break;
        default: break;
        }
    }
    if (_c == QMetaObject::WriteProperty) {
        void *_v = _a[0];
        switch (_id) {
        case 0: _t->setManagerAddr(*reinterpret_cast<QString*>(_v)); break;
        default: break;
        }
    }
}

const QMetaObject *sentinel_studio::StudioBackend::metaObject() const
{
    return QObject::d_ptr->metaObject ? QObject::d_ptr->dynamicMetaObject() : &staticMetaObject;
}

void *sentinel_studio::StudioBackend::qt_metacast(const char *_clname)
{
    if (!_clname) return nullptr;
    if (!strcmp(_clname, qt_staticMetaObjectStaticContent<qt_meta_tag_ZN15sentinel_studio13StudioBackendE_t>.strings))
        return static_cast<void*>(this);
    return QObject::qt_metacast(_clname);
}

int sentinel_studio::StudioBackend::qt_metacall(QMetaObject::Call _c, int _id, void **_a)
{
    _id = QObject::qt_metacall(_c, _id, _a);
    if (_id < 0)
        return _id;
    if (_c == QMetaObject::InvokeMetaMethod) {
        if (_id < 9)
            qt_static_metacall(this, _c, _id, _a);
        _id -= 9;
    }
    if (_c == QMetaObject::RegisterMethodArgumentMetaType) {
        if (_id < 9)
            *reinterpret_cast<QMetaType *>(_a[0]) = QMetaType();
        _id -= 9;
    }
    if (_c == QMetaObject::ReadProperty || _c == QMetaObject::WriteProperty
            || _c == QMetaObject::ResetProperty || _c == QMetaObject::BindableProperty
            || _c == QMetaObject::RegisterPropertyMetaType) {
        qt_static_metacall(this, _c, _id, _a);
        _id -= 19;
    }
    return _id;
}

// SIGNAL 0
void sentinel_studio::StudioBackend::managerAddrChanged()
{
    QMetaObject::activate(this, &staticMetaObject, 0, nullptr);
}

// SIGNAL 1
void sentinel_studio::StudioBackend::stateUpdated()
{
    QMetaObject::activate(this, &staticMetaObject, 1, nullptr);
}

// SIGNAL 2
void sentinel_studio::StudioBackend::waveformTick()
{
    QMetaObject::activate(this, &staticMetaObject, 2, nullptr);
}

// SIGNAL 3
void sentinel_studio::StudioBackend::copilotUpdated()
{
    QMetaObject::activate(this, &staticMetaObject, 3, nullptr);
}
QT_WARNING_POP
